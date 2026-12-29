package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Error is a non-2xx answer from the server.
type Error struct {
	Status  int
	Message string
	// Code is the answer's error code (Code*); "" from a server older
	// than error codes.
	Code string
	// ErrorID names, on a 500, the server's log line of the error.
	ErrorID string
	// OldName and RenamedTo are ServiceError's.
	OldName   bool
	RenamedTo string
	// held is the approval a 403 approval_required names.
	held *heldAnswer
}

func (e *Error) Error() string {
	if e.ErrorID != "" {
		return fmt.Sprintf("sheerglassd: %d: %s (error %s in the server's log)", e.Status, e.Message, e.ErrorID)
	}
	return fmt.Sprintf("sheerglassd: %d: %s", e.Status, e.Message)
}

// Client calls the control plane API with one token (owner or node).
type Client struct {
	BaseURL string
	Token   string
	// HTTP is the client used; it must not time out before a long-poll
	// (30 s). Cancel through the context instead.
	HTTP *http.Client
	// Notice, if set, receives a "notice: <text>" line for every
	// Sheerglass-Notice header of a successful answer (the CLI's stderr).
	Notice io.Writer
	// Dated, if set, receives the server's time of every successful answer
	// that has one (its Date header, to the second).
	Dated func(time.Time)
	// ServerVersion, if set, is told the server's version with each answer
	// that worked, if the server says it (ServerVersionHeader).
	ServerVersion func(string)
	// Stats, set by an agent that measures its containers and sends the
	// figures to VictoriaMetrics itself, says so on each assignment poll
	// (stats=1).
	Stats bool
	// ApprovalWait, if set, makes a request an agent's grant holds for a
	// person's approval wait for it: the client prints "approval needed:
	// <url>" there, polls the approval, and sends the request again with
	// its ticket. nil keeps the 403 as an error. Cancelling the context
	// ends the wait.
	ApprovalWait io.Writer
	// ApprovalPoll is how often the wait asks; 3 seconds when zero.
	ApprovalPoll time.Duration
	// Clock times the wait's looks at the approval; the real clock when nil.
	Clock clock.Clock
	// Each, if set, makes the context each request is sent under from the
	// caller's: a limit for one request, say. The wait for an approval
	// between two requests follows the caller's context alone, so that a
	// person has the hold's whole life to approve, not one request's limit.
	Each func(context.Context) (context.Context, context.CancelFunc)
}

// ErrHeldNotSent is in the error of a request that was held for a person's
// approval and not sent again: refused, run out, or the wait ended. Nothing
// of it ran.
var ErrHeldNotSent = errors.New("held for approval and not sent again")

// heldNotSent is the end of a wait that sent nothing: err, which says why,
// marked with ErrHeldNotSent.
type heldNotSent struct{ err error }

func (e heldNotSent) Error() string   { return e.err.Error() }
func (e heldNotSent) Unwrap() []error { return []error{e.err, ErrHeldNotSent} }

// NewClient returns a Client for baseURL (e.g. "http://100.64.0.1:7700").
func NewClient(baseURL, token string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTP: &http.Client{}}
}

// do sends in (if non-nil) as JSON and decodes a 200 answer into out (if
// non-nil). It reports whether the answer had a body (false for 204).
func (c *Client) do(ctx context.Context, method, path, token string, in, out any) (bool, error) {
	ok, _, err := c.doHeader(ctx, method, path, token, in, out)
	return ok, err
}

// doHeader is do, also returning the answer's headers.
func (c *Client) doHeader(ctx context.Context, method, path, token string, in, out any) (bool, http.Header, error) {
	var payload []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return false, nil, err
		}
		payload = b
	}
	approval := ""
	for {
		ok, hdr, held, err := c.send(ctx, method, path, token, payload, approval, out)
		if held == nil || approval != "" {
			return ok, hdr, err
		}
		// An approval is wanted, and the caller waits for it: tell the
		// person, wait, and send the same request again with the ticket.
		id, err := c.awaitApproval(ctx, token, held)
		if errors.Is(err, errFilled) {
			return false, nil, nil // a fill-in request: the person typed the value
		}
		if err != nil {
			return false, nil, heldNotSent{err}
		}
		approval = id
	}
}

// heldAnswer is a 403 approval_required.
type heldAnswer struct{ ID, URL string }

// errFilled ends the wait of a fill-in request that the person answered.
var errFilled = errors.New("filled")

// pollEvery is how often a client waiting for an approval asks.
const pollEvery = 3 * time.Second

// awaitApproval prints where to approve (to c.ApprovalWait) and polls the
// hold until it is approved (its id is returned: the ticket), answered
// (errFilled), denied or out of time. Cancelling ctx ends the wait; the
// ticket is not spent.
func (c *Client) awaitApproval(ctx context.Context, token string, h *heldAnswer) (string, error) {
	fmt.Fprintf(c.ApprovalWait, "approval needed: %s\n", h.URL)
	every := c.ApprovalPoll
	if every <= 0 {
		every = pollEvery
	}
	clk := c.Clock
	if clk == nil {
		clk = clock.Real
	}
	for {
		t := clk.NewTimer(every)
		select {
		case <-ctx.Done():
			t.Stop()
			return "", ctx.Err()
		case <-t.C():
		}
		var st ApprovalStateView
		if _, err := c.do(ctx, http.MethodGet, "/v1/approvals/"+seg(h.ID), token, nil, &st); err != nil {
			return "", err
		}
		switch st.State {
		case "approved":
			return h.ID, nil
		case "set":
			return "", errFilled
		case "denied":
			return "", errors.New("the person refused")
		case "expired", "used":
			return "", errors.New("the approval ran out or was used: ask again")
		}
	}
}

// send makes one request. A 403 approval_required that the client is set to
// wait for comes back as held (and no error).
func (c *Client) send(ctx context.Context, method, path, token string, payload []byte, approval string, out any) (bool, http.Header, *heldAnswer, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	if c.Each != nil {
		var cancel context.CancelFunc
		ctx, cancel = c.Each(ctx)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return false, nil, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if approval != "" {
		req.Header.Set("Approval", approval)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return false, nil, nil, err
	}
	defer resp.Body.Close()
	ok, hdr, err := c.finish(resp, method, path, out)
	var ae *Error
	if c.ApprovalWait != nil && approval == "" && errors.As(err, &ae) && ae.Status == http.StatusForbidden && ae.held != nil {
		return false, nil, ae.held, nil
	}
	return ok, hdr, nil, err
}

// finish reads an answer: its error, notice and body.
func (c *Client) finish(resp *http.Response, method, path string, out any) (bool, http.Header, error) {
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return false, nil, responseError(resp)
	}
	c.heard(resp)
	if c.Notice != nil {
		if n := strings.TrimSpace(resp.Header.Get("Sheerglass-Notice")); n != "" {
			fmt.Fprintf(c.Notice, "notice: %s\n", n)
		}
	}
	if c.Dated != nil {
		if at, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
			c.Dated(at)
		}
	}
	if resp.StatusCode == http.StatusNoContent {
		return false, resp.Header, nil
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return false, nil, fmt.Errorf("sheerglassd: decode %s %s: %w", method, path, err)
		}
	}
	return true, resp.Header, nil
}

// heard passes on the server's version of an answer that worked.
func (c *Client) heard(resp *http.Response) {
	if v := resp.Header.Get(ServerVersionHeader); v != "" && c.ServerVersion != nil {
		c.ServerVersion(v)
	}
}

func seg(s string) string { return url.PathEscape(s) }

// CodeOf is err's error code: a server answer's (*Error), or a service
// method's (*ServiceError, its kind's general code when it names none);
// "" for any other error, and for an answer from a server older than error
// codes.
func CodeOf(err error) string {
	var ae *Error
	if errors.As(err, &ae) {
		return ae.Code
	}
	var se *ServiceError
	if errors.As(err, &se) {
		return se.code()
	}
	return ""
}

// IsOldName reports whether err, this package's or the client's, refuses an
// app's former name.
func IsOldName(err error) bool {
	var ae *Error
	if errors.As(err, &ae) {
		return ae.OldName
	}
	var se *ServiceError
	return errors.As(err, &se) && se.OldName
}

// responseError reads a non-2xx answer's {"error": ..., "code": ...} body.
func responseError(resp *http.Response) *Error {
	var eb struct {
		ErrorBody
		ApprovalID  string `json:"approval_id"`
		ApprovalURL string `json:"approval_url"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if json.Unmarshal(raw, &eb) != nil || eb.Error == "" {
		eb.Error = http.StatusText(resp.StatusCode)
	}
	e := &Error{Status: resp.StatusCode, Message: eb.Error, Code: eb.Code, ErrorID: eb.ErrorID, OldName: eb.RenamedTo != nil}
	if e.OldName {
		e.RenamedTo = *eb.RenamedTo
	}
	// A server before error codes says approval_required in the error
	// text alone.
	held := eb.Code == CodeApprovalRequired || (eb.Code == "" && eb.Error == "approval_required")
	if resp.StatusCode == http.StatusForbidden && held && eb.ApprovalID != "" {
		e.held = &heldAnswer{ID: eb.ApprovalID, URL: eb.ApprovalURL}
	}
	return e
}

// Deploy posts an app's spec and built image digests; it returns the
// deployment id.
func (c *Client) Deploy(ctx context.Context, app, spec string, images map[string]string) (string, error) {
	out, err := c.DeployResult(ctx, app, spec, images)
	return out.DeploymentID, err
}

// DeployResult is Deploy returning the whole response, warnings included.
func (c *Client) DeployResult(ctx context.Context, app, spec string, images map[string]string) (DeployResponse, error) {
	return c.DeployCommit(ctx, app, spec, images, "")
}

// DeployCommit is DeployResult recording the git commit the deployment
// came from ("" when there is none).
func (c *Client) DeployCommit(ctx context.Context, app, spec string, images map[string]string, commit string) (DeployResponse, error) {
	var out DeployResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/deploy", c.Token, DeployRequest{Spec: spec, Images: images, Commit: commit}, &out)
	return out, err
}

// DeployNew is DeployCommit for a new app: it makes the app, also under a
// name that another app had before, and is refused if there is one of that
// name.
func (c *Client) DeployNew(ctx context.Context, app, spec string, images map[string]string, commit string) (DeployResponse, error) {
	var out DeployResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/deploy", c.Token, DeployRequest{Spec: spec, Images: images, Commit: commit, NewApp: true}, &out)
	return out, err
}

// Redeploy re-runs the latest deployment, or a chosen earlier deployment's
// images, with the current spec, overrides and secrets. A dry run returns
// only the plan.
func (c *Client) Redeploy(ctx context.Context, app string, req RedeployRequest, dryRun bool) (*RedeployResponse, error) {
	path := "/v1/apps/" + seg(app) + "/redeploy"
	if dryRun {
		path += "?dry_run=true"
	}
	var out RedeployResponse
	if _, err := c.do(ctx, http.MethodPost, path, c.Token, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResetEnv removes a dashboard override; name is "<service>.<NAME>".
func (c *Client) ResetEnv(ctx context.Context, app, name string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/apps/"+seg(app)+"/env/"+seg(name), c.Token, nil, nil)
	return err
}

// PlanDomain returns what moving app's exposed service to host would do;
// host "" plans a reset to the spec file's domain. It changes nothing.
func (c *Client) PlanDomain(ctx context.Context, app, service, host string) (*DomainPlan, error) {
	path := "/v1/apps/" + seg(app) + "/domains/" + seg(service) + "?dry_run=true"
	var out DomainPlan
	var err error
	if host == "" {
		_, err = c.do(ctx, http.MethodDelete, path, c.Token, nil, &out)
	} else {
		_, err = c.do(ctx, http.MethodPut, path, c.Token, ValueRequest{Value: host}, &out)
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// domainURL is the path of app's service's domain; deleteOld asks for the
// old host's DNS record to be deleted once the change is applied.
func domainURL(app, service string, deleteOld bool) string {
	p := "/v1/apps/" + seg(app) + "/domains/" + seg(service)
	if deleteOld {
		p += "?delete_old=true"
	}
	return p
}

// SetDomain overrides app's exposed service's domain with host and
// redeploys the app's current images; deleteOld deletes the old host's
// DNS record afterwards (a refusal is a warning).
func (c *Client) SetDomain(ctx context.Context, app, service, host string, deleteOld bool) (*DomainChangeResponse, error) {
	var out DomainChangeResponse
	if _, err := c.do(ctx, http.MethodPut, domainURL(app, service, deleteOld), c.Token, ValueRequest{Value: host}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResetDomain removes the domain override of app's exposed service and
// redeploys the app's current images on the spec file's domain; deleteOld
// as in SetDomain.
func (c *Client) ResetDomain(ctx context.Context, app, service string, deleteOld bool) (*DomainChangeResponse, error) {
	var out DomainChangeResponse
	if _, err := c.do(ctx, http.MethodDelete, domainURL(app, service, deleteOld), c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AppAccess lists who may reach each exposed service of app: the list it is
// served with, the spec file's, and whether a person's override replaces
// it.
func (c *Client) AppAccess(ctx context.Context, app string) ([]ServiceAccess, error) {
	var out []ServiceAccess
	if _, err := c.do(ctx, http.MethodGet, "/v1/apps/"+seg(app)+"/access", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// accessURL is the path of who may reach app's service.
func accessURL(app, service string) string {
	return "/v1/apps/" + seg(app) + "/access/" + seg(service)
}

// PlanAccess returns what changing who may reach app's exposed service to
// req would do (what opens, what closes); req nil plans going back to the
// spec file's list. It changes nothing.
func (c *Client) PlanAccess(ctx context.Context, app, service string, req *ServiceAccessRequest) (*AccessPlan, error) {
	path := accessURL(app, service) + "?dry_run=true"
	var out AccessPlan
	var err error
	if req == nil {
		_, err = c.do(ctx, http.MethodDelete, path, c.Token, nil, &out)
	} else {
		_, err = c.do(ctx, http.MethodPut, path, c.Token, *req, &out)
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// SetAccess overrides who may reach app's exposed service with req and
// redeploys the app's current images with it. A token is named by its
// secret, never sent. req.From, when set, is the digest of the plan shown.
func (c *Client) SetAccess(ctx context.Context, app, service string, req ServiceAccessRequest) (*AccessChangeResponse, error) {
	var out AccessChangeResponse
	if _, err := c.do(ctx, http.MethodPut, accessURL(app, service), c.Token, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ClearAccess removes the access override of app's exposed service and
// redeploys the app's current images with the spec file's list. from, when
// not "", is the digest of the plan shown (AccessPlan.From.Digest): the
// clear is refused, plan_changed, if who may reach the service changed
// since.
func (c *Client) ClearAccess(ctx context.Context, app, service, from string) (*AccessChangeResponse, error) {
	path := accessURL(app, service)
	if from != "" {
		path += "?from=" + url.QueryEscape(from)
	}
	var out AccessChangeResponse
	if _, err := c.do(ctx, http.MethodDelete, path, c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Info returns the server's registry, domain and version.
func (c *Client) Info(ctx context.Context) (*Info, error) {
	var out Info
	if _, err := c.do(ctx, http.MethodGet, "/v1/info", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Deployment returns one deployment's state, error and warnings.
func (c *Client) Deployment(ctx context.Context, id string) (*DeploymentStatus, error) {
	var out DeploymentStatus
	if _, err := c.do(ctx, http.MethodGet, "/v1/deployments/"+seg(id), c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Env returns each service's variables with sources; secrets are masked.
func (c *Client) Env(ctx context.Context, app string) (map[string][]EnvVar, error) {
	var out EnvResponse
	_, err := c.do(ctx, http.MethodGet, "/v1/apps/"+seg(app)+"/env", c.Token, nil, &out)
	return out.Services, err
}

// ConfirmEnv marks env variables an agent set as seen by the caller, a
// person, each with the hash of the value they saw.
func (c *Client) ConfirmEnv(ctx context.Context, app string, vars []EnvConfirmVar) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/env/confirm", c.Token, EnvConfirmRequest{Vars: vars}, nil)
	return err
}

// SetEnv sets a dashboard override; name is "<service>.<NAME>".
func (c *Client) SetEnv(ctx context.Context, app, name, value string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/apps/"+seg(app)+"/env/"+seg(name), c.Token, ValueRequest{Value: value}, nil)
	return err
}

// SetSecret stores or rotates a secret.
func (c *Client) SetSecret(ctx context.Context, app, name, value string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/apps/"+seg(app)+"/secrets/"+seg(name), c.Token, ValueRequest{Value: value}, nil)
	return err
}

// MakeApp makes the app called app with its first secret; refused if there
// is an app of that name.
func (c *Client) MakeApp(ctx context.Context, app, name, value string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/apps/"+seg(app)+"/secrets/"+seg(name), c.Token, SecretValueRequest{Value: value, NewApp: true}, nil)
	return err
}

// CopySecret sets a secret of app from another secret of the organisation,
// "<app>/<NAME>": the value travels inside SheerGlass and never to the
// client.
func (c *Client) CopySecret(ctx context.Context, app, name, from string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/apps/"+seg(app)+"/secrets/"+seg(name), c.Token, SecretValueRequest{From: from}, nil)
	return err
}

// RequestSecretFill asks the person to type the value of a secret in the
// web UI (an agent's call: it waits, when ApprovalWait is set, until the
// person has). The value never passes through the client.
func (c *Client) RequestSecretFill(ctx context.Context, app, name string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/secrets/"+seg(name)+"/fill", c.Token, nil, nil)
	return err
}

func (c *Client) planDeletion(ctx context.Context, path string) (*SecretDeletePlan, error) {
	var out SecretDeletePlan
	if _, err := c.do(ctx, http.MethodGet, path+"/delete", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) deletePlanned(ctx context.Context, path, plan string) error {
	_, err := c.do(ctx, http.MethodDelete, path+"?"+url.Values{"plan": {plan}}.Encode(), c.Token, nil, nil)
	return err
}

// PlanDeleteSecret says what deleting app's secret name does, changing
// nothing.
func (c *Client) PlanDeleteSecret(ctx context.Context, app, name string) (*SecretDeletePlan, error) {
	return c.planDeletion(ctx, "/v1/apps/"+seg(app)+"/secrets/"+seg(name))
}

// DeleteSecret deletes app's secret name for good, provided that still does
// what the plan of digest plan (PlanDeleteSecret) says.
func (c *Client) DeleteSecret(ctx context.Context, app, name, plan string) error {
	return c.deletePlanned(ctx, "/v1/apps/"+seg(app)+"/secrets/"+seg(name), plan)
}

// PlanDeleteBackupSecret is PlanDeleteSecret for one of the organisation's
// own secrets.
func (c *Client) PlanDeleteBackupSecret(ctx context.Context, name string) (*SecretDeletePlan, error) {
	return c.planDeletion(ctx, "/v1/backups/secrets/"+seg(name))
}

// DeleteBackupSecret is DeleteSecret for one of the organisation's own.
func (c *Client) DeleteBackupSecret(ctx context.Context, name, plan string) error {
	return c.deletePlanned(ctx, "/v1/backups/secrets/"+seg(name), plan)
}

// PlanDeletePlatformSecret is PlanDeleteSecret for one of the box's own (an
// operator).
func (c *Client) PlanDeletePlatformSecret(ctx context.Context, name string) (*SecretDeletePlan, error) {
	return c.planDeletion(ctx, "/v1/platform/secrets/"+seg(name))
}

// DeletePlatformSecret is DeleteSecret for one of the box's own (an
// operator).
func (c *Client) DeletePlatformSecret(ctx context.Context, name, plan string) error {
	return c.deletePlanned(ctx, "/v1/platform/secrets/"+seg(name), plan)
}

// SetPlatformSecret sets one of the box's own platform secrets (an operator).
func (c *Client) SetPlatformSecret(ctx context.Context, name, value string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/platform/secrets/"+seg(name), c.Token, ValueRequest{Value: value}, nil)
	return err
}

// SetBackupSecret sets one of the organisation's own backup secrets.
func (c *Client) SetBackupSecret(ctx context.Context, name, value string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/backups/secrets/"+seg(name), c.Token, ValueRequest{Value: value}, nil)
	return err
}

// RevealSecret returns a secret's value (owner only; audited).
func (c *Client) RevealSecret(ctx context.Context, app, name string) (string, error) {
	var out RevealResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/secrets/"+seg(name)+"/reveal", c.Token, nil, &out)
	return out.Value, err
}

// Logs streams an app's logs (one service's if service is set) from since
// ago as text lines "<time> <service> <message>". With follow the stream
// stays open for new lines until it is closed or ctx ends.
func (c *Client) Logs(ctx context.Context, app, service string, since time.Duration, follow bool) (io.ReadCloser, error) {
	q := url.Values{"since": {since.String()}}
	if service != "" {
		q.Set("service", service)
	}
	if follow {
		q.Set("follow", "true")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/apps/"+seg(app)+"/logs?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		return nil, responseError(resp)
	}
	c.heard(resp)
	return resp.Body, nil
}

// Metrics returns an app's recent CPU, memory and restarts per service.
func (c *Client) Metrics(ctx context.Context, app string) (*MetricsSummary, error) {
	var out MetricsSummary
	if _, err := c.do(ctx, http.MethodGet, "/v1/apps/"+seg(app)+"/metrics", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// MetricsRange returns an app's CPU and memory over the last rng.
func (c *Client) MetricsRange(ctx context.Context, app string, rng time.Duration) (*Series, error) {
	var out Series
	path := "/v1/apps/" + seg(app) + "/metrics?range=" + url.QueryEscape(rng.String())
	if _, err := c.do(ctx, http.MethodGet, path, c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Status returns apps, deployments, nodes and backups.
func (c *Client) Status(ctx context.Context) (*Status, error) {
	var out Status
	if _, err := c.do(ctx, http.MethodGet, "/v1/status", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Register joins a node with a single-use join token and returns its id and
// node token. publicKey is the node's sealing key ("" from a node without
// one). It does not use c.Token.
func (c *Client) Register(ctx context.Context, joinToken string, node NodeInfo, publicKey string) (*RegisterResponse, error) {
	var out RegisterResponse
	if _, err := c.do(ctx, http.MethodPost, "/v1/nodes/register", joinToken, RegisterRequest{Node: node, PublicKey: publicKey}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Assignment long-polls for the node's assignment newer than after. It
// returns nil, nil when nothing changed within the server's poll timeout.
func (c *Client) Assignment(ctx context.Context, nodeID string, after int64) (*model.Assignment, error) {
	var out model.Assignment
	ok, err := c.do(ctx, http.MethodGet, "/v1/nodes/"+seg(nodeID)+"/assignment?after="+strconv.FormatInt(after, 10)+"&"+sealCapability+"=1", c.Token, nil, &out)
	if err != nil || !ok {
		return nil, err
	}
	return &out, nil
}

// PollAnswer is a long-poll's answer: the node's assignment when it is
// newer than the one asked after (nil: unchanged), and the version the
// server asks the agent to upgrade to ("" for none).
type PollAnswer struct {
	Assignment    *model.Assignment
	TargetVersion string
	// KeyChallenge is the sealed key-rotation challenge the server put on
	// the answer ("" for none); see PollKey.
	KeyChallenge string
	// ReportRequested: the server asks the agent to report after this poll
	// (ReportRequestHeader).
	ReportRequested bool
}

// Poll long-polls like Assignment, telling the server the agent's version
// (?version=); the answer's TargetVersionHeader asks it to follow the
// server's version.
func (c *Client) Poll(ctx context.Context, nodeID string, after int64, version string) (PollAnswer, error) {
	return c.PollKey(ctx, nodeID, after, version, false)
}

// PollKey is Poll that, with rotate, also asks for a key-rotation challenge
// (an agent with a staged key does): the answer's KeyChallenge is a nonce
// sealed to the node's current key. Every poll says the agent can open
// sealed values (seal=1), roll a container (rolling=1), rename a running
// one (rename=1), run the verifier (verify=1) and ask the tailnet
// (tailnet=1), and that it polls on while it applies (aliveMark).
func (c *Client) PollKey(ctx context.Context, nodeID string, after int64, version string, rotate bool) (PollAnswer, error) {
	return c.poll(ctx, nodeID, after, version, rotate, aliveYes)
}

// PollApplying is the poll of an agent that is applying an assignment: it
// shows that the node is alive and asks for nothing (no generation is after
// the highest one).
func (c *Client) PollApplying(ctx context.Context, nodeID, version string) error {
	_, err := c.poll(ctx, nodeID, math.MaxInt64, version, false, aliveApplying)
	return err
}

func (c *Client) poll(ctx context.Context, nodeID string, after int64, version string, rotate bool, alive string) (PollAnswer, error) {
	var out model.Assignment
	path := "/v1/nodes/" + seg(nodeID) + "/assignment?after=" + strconv.FormatInt(after, 10) + "&" + sealCapability + "=1&" + rollingCapability + "=1&" + renameCapability + "=1&" + verifyCapability + "=1&" + tailnetCapability + "=1&" + aliveMark + "=" + alive
	if rotate {
		path += "&" + rotateQuery + "=1"
	}
	if c.Stats {
		path += "&" + statsCapability + "=1"
	}
	if version != "" {
		path += "&version=" + url.QueryEscape(version)
	}
	ok, h, err := c.doHeader(ctx, http.MethodGet, path, c.Token, nil, &out)
	if err != nil {
		return PollAnswer{}, err
	}
	var a PollAnswer
	if ok {
		a.Assignment = &out
	}
	if h != nil {
		a.TargetVersion = h.Get(TargetVersionHeader)
		a.KeyChallenge = h.Get(KeyChallengeHeader)
		a.ReportRequested = h.Get(ReportRequestHeader) == "1"
	}
	return a, nil
}

// RegistryLogin asks for the node's pull login for image on behalf of the
// organisation org ("" for the box's platform containers); nil when there
// is none. own says whether the node's own login and the images already on
// it may serve the pull (NodeLoginHeader).
func (c *Client) RegistryLogin(ctx context.Context, nodeID, image, org string) (l *model.RegistryAuth, own bool, err error) {
	var out model.RegistryAuth
	q := "image=" + url.QueryEscape(image) + "&" + sealCapability + "=1"
	if org != "" {
		q += "&org=" + url.QueryEscape(org)
	}
	ok, hdr, err := c.doHeader(ctx, http.MethodGet, "/v1/nodes/"+seg(nodeID)+"/registry-login?"+q, c.Token, nil, &out)
	if err != nil {
		return nil, false, err
	}
	own = hdr.Get(NodeLoginHeader) == "own"
	if !ok {
		return nil, own, nil
	}
	return &out, own, nil
}

// Report sends the node's actual state and events.
func (c *Client) Report(ctx context.Context, nodeID string, r Report) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/nodes/"+seg(nodeID)+"/report", c.Token, r, nil)
	return err
}

// Audit lists the audit log; verify also checks the hash chain.
func (c *Client) Audit(ctx context.Context, verify bool) (*AuditResponse, error) {
	return c.AuditList(ctx, AuditQuery{Verify: verify})
}

// AuditQuery narrows AuditList. Zero fields match everything; Newest lists the
// newest entries first and Before (a seq) keeps only older ones.
type AuditQuery struct {
	Action, Actor, Target, Source, App string
	Limit                              int
	Newest                             bool
	Before                             int64
	After                              int64 // only entries after this seq (the next page, oldest first)
	Verify                             bool  // also check the hash chain

	more *bool // set, the server's Audit and PlatformAudit say there whether entries follow
}

// TellingMore is q with more set: Service.Audit and Service.PlatformAudit
// then say there whether entries follow the page they answer, which may end
// before its limit when its entries are large.
func (q AuditQuery) TellingMore(more *bool) AuditQuery {
	q.more = more
	return q
}

// AuditList lists the audit log, filtered by q. With no limit it reads every
// page the server answers (each at most MaxAuditPage entries).
func (c *Client) AuditList(ctx context.Context, q AuditQuery) (*AuditResponse, error) {
	res, err := c.auditPage(ctx, q)
	for err == nil && q.Limit == 0 && res.More && len(res.Entries) > 0 {
		next := q
		next.Verify = false
		if last := res.Entries[len(res.Entries)-1].Seq; q.Newest {
			next.Before = last
		} else {
			next.After = last
		}
		var more *AuditResponse
		if more, err = c.auditPage(ctx, next); err == nil {
			res.Entries, res.More = append(res.Entries, more.Entries...), more.More
			q = next
		}
	}
	return res, err
}

func (c *Client) auditPage(ctx context.Context, q AuditQuery) (*AuditResponse, error) {
	v := url.Values{}
	for k, s := range map[string]string{"action": q.Action, "actor": q.Actor, "target": q.Target, "source": q.Source, "app": q.App} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	if q.Newest {
		v.Set("order", "desc")
	}
	if q.Before > 0 {
		v.Set("before", strconv.FormatInt(q.Before, 10))
	}
	if q.After > 0 {
		v.Set("after", strconv.FormatInt(q.After, 10))
	}
	if q.Verify {
		v.Set("verify", "1")
	}
	path := "/v1/audit"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	var out AuditResponse
	if _, err := c.do(ctx, http.MethodGet, path, c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyAudit checks the audit hash chain on the server.
func (c *Client) VerifyAudit(ctx context.Context) (*AuditVerifyResponse, error) {
	var out AuditVerifyResponse
	if _, err := c.do(ctx, http.MethodGet, "/v1/audit/verify", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AuditProof is what each entry of the organisation's log after after adds to
// its hash, one page of it; entries adds the entries themselves.
func (c *Client) AuditProof(ctx context.Context, after int64, entries bool) (*AuditProof, error) {
	return c.auditProof(ctx, "/v1/audit/proof", after, entries)
}

// PlatformAuditProof is AuditProof for the platform's log (operators only).
func (c *Client) PlatformAuditProof(ctx context.Context, after int64, entries bool) (*AuditProof, error) {
	return c.auditProof(ctx, "/v1/platform/audit/proof", after, entries)
}

func (c *Client) auditProof(ctx context.Context, path string, after int64, entries bool) (*AuditProof, error) {
	path += "?after=" + strconv.FormatInt(after, 10)
	if entries {
		path += "&entries=1"
	}
	var out AuditProof
	if _, err := c.do(ctx, http.MethodGet, path, c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PlatformAuditVerify checks every audit log on the server (operators only).
func (c *Client) PlatformAuditVerify(ctx context.Context) (*PlatformAuditVerify, error) {
	var out PlatformAuditVerify
	if _, err := c.do(ctx, http.MethodGet, "/v1/platform/audit/verify", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AcceptAuditBreak accepts the problems that req names (operators only).
func (c *Client) AcceptAuditBreak(ctx context.Context, req PlatformAuditAcceptRequest) (*PlatformAuditVerify, error) {
	var out PlatformAuditVerify
	if _, err := c.do(ctx, http.MethodPost, "/v1/platform/audit/accept", c.Token, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Backups returns every resource's backup state.
func (c *Client) Backups(ctx context.Context) ([]BackupStatus, error) {
	var out []BackupStatus
	if _, err := c.do(ctx, http.MethodGet, "/v1/backups", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RunBackup asks the node holding app/resource to back it up now; it
// returns the request id its results carry.
func (c *Client) RunBackup(ctx context.Context, app, resource string) (string, error) {
	var out BackupRunResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/backups/run", c.Token, BackupRunRequest{App: app, Resource: resource}, &out)
	return out.RequestID, err
}

// ConfirmRecoveryKey tells the server the recovery key is stored off the
// box. Confirming again succeeds.
func (c *Client) ConfirmRecoveryKey(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/recovery-key/confirm", c.Token, nil, nil)
	return err
}

// CheckBackup asks the node holding app/resource to check its backups now
// (with a full restore when full); it returns the request id.
func (c *Client) CheckBackup(ctx context.Context, app, resource string, full bool) (string, error) {
	var out BackupRunResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/backups/check", c.Token, BackupRunRequest{App: app, Resource: resource, Full: full}, &out)
	return out.RequestID, err
}

// BackupRequests returns the node's pending on-demand backup runs.
func (c *Client) BackupRequests(ctx context.Context, nodeID string) ([]BackupRequest, error) {
	var out BackupRequestsResponse
	if _, err := c.do(ctx, http.MethodGet, "/v1/nodes/"+seg(nodeID)+"/backup-requests", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return out.Requests, nil
}

// BackupResult reports one backup or check run of the node.
func (c *Client) BackupResult(ctx context.Context, nodeID string, r BackupResult) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/nodes/"+seg(nodeID)+"/backups", c.Token, r, nil)
	return err
}

// Import asks the node holding app/resource to import into it; it returns
// the request id to follow with ImportStatus.
func (c *Client) Import(ctx context.Context, app, resource string, req ImportRequest) (string, error) {
	var out ImportResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/resources/"+seg(resource)+"/import", c.Token, req, &out)
	return out.RequestID, err
}

// ImportStatus returns one import's state and, once reported, its result.
func (c *Client) ImportStatus(ctx context.Context, id string) (*ImportStatus, error) {
	var out ImportStatus
	if _, err := c.do(ctx, http.MethodGet, "/v1/imports/"+seg(id), c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReportImport reports the outcome of one import the node ran.
func (c *Client) ReportImport(ctx context.Context, nodeID string, r ImportResult) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/nodes/"+seg(nodeID)+"/imports", c.Token, r, nil)
	return err
}

// CleanupOrders reads the node's cleanup policy and its pending "clean up
// now" requests.
func (c *Client) CleanupOrders(ctx context.Context, nodeID string) (model.CleanupOrders, error) {
	var out model.CleanupOrders
	_, err := c.do(ctx, http.MethodGet, "/v1/nodes/"+seg(nodeID)+"/cleanup", c.Token, nil, &out)
	return out, err
}

// CleanupImages reads the deployment history of the apps on the node: the
// image refs of each service's latest deployments, newest first.
func (c *Client) CleanupImages(ctx context.Context, nodeID string) (model.CleanupPlanInput, error) {
	var out model.CleanupPlanInput
	_, err := c.do(ctx, http.MethodGet, "/v1/nodes/"+seg(nodeID)+"/cleanup/images", c.Token, nil, &out)
	return out, err
}

// AuditWitness tells the server how far the node holds each audit log, and the
// heads that a later log didn't continue, and returns the links since. A server
// older than v0.20.0 answers 404.
func (c *Client) AuditWitness(ctx context.Context, nodeID string, in AuditWitnessRequest) (*AuditWitnessResponse, error) {
	var out AuditWitnessResponse
	if _, err := c.do(ctx, http.MethodPost, "/v1/nodes/"+seg(nodeID)+"/audit-witness", c.Token, in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReportCleanup reports one cleanup run of the node.
func (c *Client) ReportCleanup(ctx context.Context, nodeID string, r model.CleanupResult) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/nodes/"+seg(nodeID)+"/cleanup", c.Token, r, nil)
	return err
}

// Settings lists every platform setting with its source, default and value.
func (c *Client) Settings(ctx context.Context) (*SettingsResponse, error) {
	var out SettingsResponse
	if _, err := c.do(ctx, http.MethodGet, "/v1/settings", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Setting returns one platform setting.
func (c *Client) Setting(ctx context.Context, key string) (*SettingView, error) {
	var out SettingView
	if _, err := c.do(ctx, http.MethodGet, "/v1/settings/"+seg(key), c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Zones lists the zones the Cloudflare token can see, each marked with
// whether SheerGlass may manage it, and what the token lacks.
func (c *Client) Zones(ctx context.Context) (*ZonesView, error) {
	var out ZonesView
	if _, err := c.do(ctx, http.MethodGet, "/v1/zones", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DNS lists the DNS records and tunnel routes SheerGlass created outside
// the box.
func (c *Client) DNS(ctx context.Context) (*DNSView, error) {
	var out DNSView
	if _, err := c.do(ctx, http.MethodGet, "/v1/dns", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteDNS deletes one tagged, unused DNS record of a managed zone.
func (c *Client) DeleteDNS(ctx context.Context, zoneID, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/dns/"+seg(zoneID)+"/"+seg(id), c.Token, nil, nil)
	return err
}

// PutSettings saves one group's settings (null resets a key); with dryRun
// it only reports what the save would do.
func (c *Client) PutSettings(ctx context.Context, values map[string]json.RawMessage, dryRun bool) (*SettingsResult, error) {
	return c.SaveSettings(ctx, SettingsRequest{Values: values}, dryRun)
}

// SaveSettings saves req (PUT /v1/settings), or with dryRun reports what
// the save would do.
func (c *Client) SaveSettings(ctx context.Context, req SettingsRequest, dryRun bool) (*SettingsResult, error) {
	path := "/v1/settings"
	if dryRun {
		path += "?dry_run=true"
	}
	var out SettingsResult
	if _, err := c.do(ctx, http.MethodPut, path, c.Token, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Apps lists the apps with their status.
func (c *Client) Apps(ctx context.Context) ([]AppSummary, error) {
	var out []AppSummary
	if _, err := c.do(ctx, http.MethodGet, "/v1/apps", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// App returns one app's detail.
func (c *Client) App(ctx context.Context, app string) (*AppDetail, error) {
	var out AppDetail
	if _, err := c.do(ctx, http.MethodGet, "/v1/apps/"+seg(app), c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Deployments lists an app's deployments, newest first; limit 0 is the
// server's default.
func (c *Client) Deployments(ctx context.Context, app string, limit int) ([]Deployment, error) {
	path := "/v1/apps/" + seg(app) + "/deployments"
	if limit != 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var out []Deployment
	if _, err := c.do(ctx, http.MethodGet, path, c.Token, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Secrets lists an app's secret names; never values.
func (c *Client) Secrets(ctx context.Context, app string) ([]SecretInfo, error) {
	var out []SecretInfo
	if _, err := c.do(ctx, http.MethodGet, "/v1/apps/"+seg(app)+"/secrets", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// JoinToken mints a single-use join token; replace, a registered node's
// name, lets it re-register that node.
func (c *Client) JoinToken(ctx context.Context, replace string) (string, error) {
	var out JoinTokenResponse
	if _, err := c.do(ctx, http.MethodPost, "/v1/join-tokens", c.Token, JoinTokenRequest{Replace: replace}, &out); err != nil {
		return "", err
	}
	return out.Token, nil
}

// StartRun queues a run of a command in a throwaway container of one of
// app's services; follow it with Run and RunOutput.
func (c *Client) StartRun(ctx context.Context, app string, req RunRequest) (RunInfo, error) {
	var out RunInfo
	_, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/runs", c.Token, req, &out)
	return out, err
}

// ExportSecrets returns every secret of app as a .env file, and their names.
func (c *Client) ExportSecrets(ctx context.Context, app string) (ExportResponse, error) {
	var out ExportResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/secrets/export", c.Token, nil, &out)
	return out, err
}

// DBQuery starts a run of SQL in one of app's postgres resources; follow it
// as a run.
func (c *Client) DBQuery(ctx context.Context, app string, req DBQueryRequest) (RunInfo, error) {
	var out RunInfo
	_, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/db/query", c.Token, req, &out)
	return out, err
}

// RunJob runs app's job now, as its spec defines it; follow it with Run
// and RunOutput.
func (c *Client) RunJob(ctx context.Context, app, job string) (RunInfo, error) {
	var out RunInfo
	_, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/jobs/"+seg(job)+"/run", c.Token, nil, &out)
	return out, err
}

// Runs lists app's runs, newest first; a non-empty job keeps that job's.
func (c *Client) Runs(ctx context.Context, app, job string) ([]RunInfo, error) {
	path := "/v1/apps/" + seg(app) + "/runs"
	if job != "" {
		path += "?" + url.Values{"job": {job}}.Encode()
	}
	var out RunsResponse
	if _, err := c.do(ctx, http.MethodGet, path, c.Token, nil, &out); err != nil {
		return nil, err
	}
	return out.Runs, nil
}

// Run returns one run.
func (c *Client) Run(ctx context.Context, id string) (RunInfo, error) {
	var out RunInfo
	_, err := c.do(ctx, http.MethodGet, "/v1/runs/"+seg(id), c.Token, nil, &out)
	return out, err
}

// RunOutput returns a run's output from offset from, waiting up to wait
// (the server caps it at 25 s) for new bytes or the run's end.
func (c *Client) RunOutput(ctx context.Context, id string, from int64, wait time.Duration) (RunOutput, error) {
	q := url.Values{"from": {strconv.FormatInt(from, 10)}, "wait": {wait.String()}}
	var out RunOutput
	_, err := c.do(ctx, http.MethodGet, "/v1/runs/"+seg(id)+"/output?"+q.Encode(), c.Token, nil, &out)
	return out, err
}

// StopRun asks for a run to be stopped.
func (c *Client) StopRun(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/runs/"+seg(id)+"/stop", c.Token, nil, nil)
	return err
}

// NodeRuns returns at most max runs the node must start (oldest first; the
// rest stay queued) and those it must stop.
func (c *Client) NodeRuns(ctx context.Context, nodeID string, max int) (NodeRuns, error) {
	var out NodeRuns
	q := url.Values{"max": {strconv.Itoa(max)}, sealCapability: {"1"}}
	_, err := c.do(ctx, http.MethodGet, "/v1/nodes/"+seg(nodeID)+"/runs?"+q.Encode(), c.Token, nil, &out)
	return out, err
}

// RunStarted reports that the node started (or adopted) a run's
// container; reporting it again is accepted until the run finishes.
func (c *Client) RunStarted(ctx context.Context, nodeID, id string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/nodes/"+seg(nodeID)+"/runs/"+seg(id)+"/started", c.Token, nil, nil)
	return err
}

// AppendRunOutput sends a chunk of a run's output written at offset (at
// most 1 MiB); it returns every byte the server has accepted so far.
func (c *Client) AppendRunOutput(ctx context.Context, nodeID, id string, offset int64, b []byte) (int64, error) {
	u := c.BaseURL + "/v1/nodes/" + seg(nodeID) + "/runs/" + seg(id) + "/output?offset=" + strconv.FormatInt(offset, 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, responseError(resp)
	}
	var out RunChunkResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, fmt.Errorf("sheerglassd: decode run output answer: %w", err)
	}
	return out.Total, nil
}

// FinishRun reports how a run ended.
func (c *Client) FinishRun(ctx context.Context, nodeID, id string, f RunFinish) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/nodes/"+seg(nodeID)+"/runs/"+seg(id)+"/finish", c.Token, f, nil)
	return err
}

// CopyOut streams path (slash-separated, relative to the volume; "" for all
// of it) of app's volume resource volume: the file as is (kind CopyFile) or
// the directory as a tar stream (CopyTar), at most max bytes (0: 2 GiB).
// The caller closes the body; a read error means the copy was cut short.
func (c *Client) CopyOut(ctx context.Context, app, volume, path string, max int64) (io.ReadCloser, string, error) {
	q := url.Values{"path": {path}}
	if max != 0 {
		q.Set("max", strconv.FormatInt(max, 10))
	}
	u := c.BaseURL + "/v1/apps/" + seg(app) + "/volumes/" + seg(volume) + "/files?" + q.Encode()
	// A copy is always held for an agent: wait for the approval as every
	// other call does, then send the same request again with the ticket.
	approval := ""
	var resp *http.Response
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("Authorization", "Bearer "+c.Token)
		if approval != "" {
			req.Header.Set("Approval", approval)
		}
		if resp, err = c.HTTP.Do(req); err != nil {
			return nil, "", err
		}
		if resp.StatusCode == http.StatusOK {
			break
		}
		rerr := responseError(resp)
		resp.Body.Close()
		if c.ApprovalWait == nil || approval != "" || rerr.held == nil {
			return nil, "", rerr
		}
		id, err := c.awaitApproval(ctx, c.Token, rerr.held)
		if err != nil {
			return nil, "", heldNotSent{err}
		}
		approval = id
	}
	c.heard(resp)
	kind := resp.Header.Get(HeaderCopyKind)
	if kind != CopyFile && kind != CopyTar {
		resp.Body.Close()
		return nil, "", fmt.Errorf("sheerglassd: copy of unknown kind %q", kind)
	}
	return resp.Body, kind, nil
}

// AnswerCopy sends the node's answer to copy id: body, of kind CopyFile or
// CopyTar, streamed as it is read. A read error from body cuts the upload.
func (c *Client) AnswerCopy(ctx context.Context, nodeID, id, kind string, body io.Reader) error {
	return c.answerCopy(ctx, nodeID, id, map[string]string{HeaderCopyKind: kind}, body)
}

// RefuseCopy answers copy id with the node's refusal msg (a short reason,
// never file contents).
func (c *Client) RefuseCopy(ctx context.Context, nodeID, id, msg string) error {
	return c.answerCopy(ctx, nodeID, id, map[string]string{HeaderCopyError: copyRefusal(msg)}, nil)
}

func (c *Client) answerCopy(ctx context.Context, nodeID, id string, headers map[string]string, body io.Reader) error {
	return c.postNodeAnswer(ctx, "/v1/nodes/"+seg(nodeID)+"/copies/"+seg(id), headers, body)
}

// AnswerLogs answers log read id with body: the node's lines, streamed as
// they are read. A read error from body cuts the upload.
func (c *Client) AnswerLogs(ctx context.Context, nodeID, id string, body io.Reader) error {
	return c.postNodeAnswer(ctx, "/v1/nodes/"+seg(nodeID)+"/logs/"+seg(id), nil, body)
}

// RefuseLogs answers log read id with the node's refusal msg (a short
// reason, never log content).
func (c *Client) RefuseLogs(ctx context.Context, nodeID, id, msg string) error {
	msg = copyRefusal(msg)
	if msg == "" {
		msg = "the node refused the read" // an empty header would be an answer
	}
	return c.postNodeAnswer(ctx, "/v1/nodes/"+seg(nodeID)+"/logs/"+seg(id), map[string]string{HeaderCopyError: msg}, nil)
}

// postNodeAnswer POSTs a node's streamed answer (a copy's, a log read's)
// to path with headers.
func (c *Client) postNodeAnswer(ctx context.Context, path string, headers map[string]string, body io.Reader) error {
	u := c.BaseURL + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return responseError(resp)
	}
	return nil
}

// CreateOrg creates an organisation; the calling account becomes its owner.
func (c *Client) CreateOrg(ctx context.Context, slug, name string) (OrgView, error) {
	var out OrgView
	_, err := c.do(ctx, http.MethodPost, "/v1/orgs", c.Token, CreateOrgRequest{Slug: slug, Name: name}, &out)
	return out, err
}

// RenameApp renames app to name in the token's organisation.
func (c *Client) RenameApp(ctx context.Context, app, name string) (*RenameResult, error) {
	var out RenameResult
	if _, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/rename", c.Token, RenameRequest{Name: name}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PlanRemoveApp says what removing app, which was never deployed, takes
// with it, changing nothing.
func (c *Client) PlanRemoveApp(ctx context.Context, app string) (*AppRemovePlan, error) {
	var out AppRemovePlan
	if _, err := c.do(ctx, http.MethodGet, "/v1/apps/"+seg(app)+"/remove", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RemoveApp removes app, provided that still takes with it what the plan of
// digest plan (PlanRemoveApp) says; it returns what went.
func (c *Client) RemoveApp(ctx context.Context, app, plan string) (*AppRemovePlan, error) {
	var out AppRemovePlan
	if _, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/remove", c.Token, RemoveAppRequest{Plan: plan}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PlanMove says what moving app into organisation to (a slug), as name
// ("" keeps its name), would do, changing nothing (operators only).
func (c *Client) PlanMove(ctx context.Context, app, to, name string) (*MovePlan, error) {
	q := url.Values{"to": {to}}
	if name != "" {
		q.Set("name", name)
	}
	var out MovePlan
	if _, err := c.do(ctx, http.MethodGet, "/v1/apps/"+seg(app)+"/move?"+q.Encode(), c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// MoveApp moves app into organisation to (a slug), as name ("" keeps its
// name), provided the move still does what the plan of digest plan (from
// PlanMove) says (operators only).
func (c *Client) MoveApp(ctx context.Context, app, to, name, plan string) (*MoveResult, error) {
	var out MoveResult
	if _, err := c.do(ctx, http.MethodPost, "/v1/apps/"+seg(app)+"/move", c.Token, MoveRequest{To: to, Name: name, Plan: plan}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RenameOrg changes the token's organisation's slug and name ("" keeps
// one).
func (c *Client) RenameOrg(ctx context.Context, slug, name string) error {
	_, err := c.do(ctx, http.MethodPatch, "/v1/org", c.Token, RenameOrgRequest{Slug: slug, Name: name}, nil)
	return err
}

// DeleteOrg deletes the token's organisation, which must have no apps.
func (c *Client) DeleteOrg(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/org", c.Token, nil, nil)
	return err
}

// Members lists the organisation's members' bindings (only the caller's
// own for a member without org.read at organisation scope).
func (c *Client) Members(ctx context.Context) ([]BindingView, error) {
	var out []BindingView
	_, err := c.do(ctx, http.MethodGet, "/v1/org/members", c.Token, nil, &out)
	return out, err
}

// SetMemberAccess gives a member a role on the organisation (no apps) or
// on each named app; its tokens and sessions in the organisation are
// revoked.
func (c *Client) SetMemberAccess(ctx context.Context, account string, req AccessRequest) (MemberChange, error) {
	var out MemberChange
	_, err := c.do(ctx, http.MethodPut, "/v1/org/members/"+seg(account), c.Token, req, &out)
	return out, err
}

// RemoveMemberAccess removes a member's binding on app ("" for its
// organisation binding); its tokens and sessions in the organisation are
// revoked.
func (c *Client) RemoveMemberAccess(ctx context.Context, account, app string) (MemberChange, error) {
	var out MemberChange
	path := "/v1/org/members/" + seg(account) + "/access"
	if app != "" {
		path += "?app=" + url.QueryEscape(app)
	}
	_, err := c.do(ctx, http.MethodDelete, path, c.Token, nil, &out)
	return out, err
}

// Roles lists the built-in roles and their permissions.
func (c *Client) Roles(ctx context.Context) ([]RoleView, error) {
	var out []RoleView
	_, err := c.do(ctx, http.MethodGet, "/v1/roles", c.Token, nil, &out)
	return out, err
}

// RemoveMember removes a member from the organisation.
func (c *Client) RemoveMember(ctx context.Context, account string) (MemberChange, error) {
	var out MemberChange
	_, err := c.do(ctx, http.MethodDelete, "/v1/org/members/"+seg(account), c.Token, nil, &out)
	return out, err
}

// ApproveNodeKey approves, for the organisation, the key node re-registered
// with, as keyID names it.
func (c *Client) ApproveNodeKey(ctx context.Context, node, keyID string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/org/nodes/"+seg(node)+"/approve-key", c.Token, NodeKeyApproval{KeyID: keyID}, nil)
	return err
}

// LeaveOrg removes the calling account from the organisation.
func (c *Client) LeaveOrg(ctx context.Context) (MemberChange, error) {
	var out MemberChange
	_, err := c.do(ctx, http.MethodPost, "/v1/org/leave", c.Token, nil, &out)
	return out, err
}

// CreateInvite issues an invite code to the organisation with a role on
// the organisation (no apps) or on each named app.
func (c *Client) CreateInvite(ctx context.Context, req InviteRequest) (InviteResponse, error) {
	var out InviteResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/org/invites", c.Token, req, &out)
	return out, err
}

// CreatePlatformInvite issues an invite code for an operator account, for reason.
func (c *Client) CreatePlatformInvite(ctx context.Context, reason string) (InviteResponse, error) {
	var out InviteResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/platform/invites", c.Token, AccountReasonRequest{Reason: reason}, &out)
	return out, err
}

// Invites lists the organisation's open invites (never their codes).
func (c *Client) Invites(ctx context.Context) ([]InviteView, error) {
	var out []InviteView
	_, err := c.do(ctx, http.MethodGet, "/v1/org/invites", c.Token, nil, &out)
	return out, err
}

// RevokeInvite revokes the organisation's open invite id.
func (c *Client) RevokeInvite(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/org/invites/"+seg(id), c.Token, nil, nil)
	return err
}

// PlatformInvites lists the open operator invites (operators only).
func (c *Client) PlatformInvites(ctx context.Context) ([]InviteView, error) {
	var out []InviteView
	_, err := c.do(ctx, http.MethodGet, "/v1/platform/invites", c.Token, nil, &out)
	return out, err
}

// RevokePlatformInvite revokes the open operator invite id.
func (c *Client) RevokePlatformInvite(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/platform/invites/"+seg(id), c.Token, nil, nil)
	return err
}

// Tokens lists the caller's tokens (and, for owners and admins, the
// organisation's integration tokens), by id.
func (c *Client) Tokens(ctx context.Context) ([]TokenView, error) {
	var out []TokenView
	_, err := c.do(ctx, http.MethodGet, "/v1/tokens", c.Token, nil, &out)
	return out, err
}

// CreateToken issues an API token; it is returned only here.
func (c *Client) CreateToken(ctx context.Context, req TokenRequest) (string, error) {
	var out TokenResponse
	if _, err := c.do(ctx, http.MethodPost, "/v1/tokens", c.Token, req, &out); err != nil {
		return "", err
	}
	return out.Token, nil
}

// RevokeToken deletes a token by id.
func (c *Client) RevokeToken(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/tokens/"+seg(id), c.Token, nil, nil)
	return err
}

// Grants lists the caller's agent grants (the organisation's, for owners
// and admins).
func (c *Client) Grants(ctx context.Context) ([]GrantView, error) {
	var out []GrantView
	_, err := c.do(ctx, http.MethodGet, "/v1/grants", c.Token, nil, &out)
	return out, err
}

// RevokeGrant ends an agent grant by id, with its tokens.
func (c *Client) RevokeGrant(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/grants/"+seg(id), c.Token, nil, nil)
	return err
}

// SignIn signs in with an account's password and TOTP code and returns a
// token for body.Org (the first organisation by name when empty), shown
// once. It needs no token.
func (c *Client) SignIn(ctx context.Context, body SignInBody) (SignInResponse, error) {
	var out SignInResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/signin", "", body, &out)
	return out, err
}

// AcceptInvite creates account name from an invite code and returns its
// TOTP URI, shown once. It needs no token.
func (c *Client) AcceptInvite(ctx context.Context, code, name, password string) (AcceptInviteResponse, error) {
	var out AcceptInviteResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/invites/accept", "", AcceptInviteBody{Code: code, Name: name, Password: password}, &out)
	return out, err
}

// SwitchOrg moves the client's own sign-in to the organisation slug: the
// answer carries the new token, and the old one is spent.
func (c *Client) SwitchOrg(ctx context.Context, slug string) (SignInResponse, error) {
	var out SignInResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/account/org", c.Token, SwitchOrgBody{Org: slug}, &out)
	return out, err
}

// JoinOrg takes an organisation invite code for the signed-in account (the
// client's own sign-in token), which joins the invite's organisation, and
// returns that organisation.
func (c *Client) JoinOrg(ctx context.Context, code string) (OrgView, error) {
	var out OrgView
	_, err := c.do(ctx, http.MethodPost, "/v1/account/join", c.Token, JoinOrgBody{Code: code}, &out)
	return out, err
}

// ConfirmTOTP confirms a new account's TOTP with a code and signs in, as
// SignIn does. It needs no token.
func (c *Client) ConfirmTOTP(ctx context.Context, body SignInBody) (SignInResponse, error) {
	var out SignInResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/account/totp", "", body, &out)
	return out, err
}

// RotateTOTP starts replacing the signed-in account's authenticator: the
// password and a current code prove it, and the answer is the new seed's
// URI, shown once. The old seed works until ConfirmRotateTOTP.
func (c *Client) RotateTOTP(ctx context.Context, password, code string) (RotateTOTPResponse, error) {
	var out RotateTOTPResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/account/totp/rotate", c.Token, RotateTOTPBody{Password: password, TOTP: code}, &out)
	return out, err
}

// ConfirmRotateTOTP finishes the replacement with a code from the new seed;
// the account's other sessions and sign-in tokens end, and the answer says
// how many integration tokens it made still work.
func (c *Client) ConfirmRotateTOTP(ctx context.Context, code string) (ConfirmRotateResponse, error) {
	var out ConfirmRotateResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/account/totp/rotate/confirm", c.Token, ConfirmRotateBody{TOTP: code}, &out)
	return out, err
}

// ChangePassword replaces the signed-in account's password, proved by the
// current one and an authenticator code; the account's other sessions and
// sign-in tokens end.
func (c *Client) ChangePassword(ctx context.Context, body ChangePasswordBody) (PasswordChanged, error) {
	var out PasswordChanged
	_, err := c.do(ctx, http.MethodPost, "/v1/account/password", c.Token, body, &out)
	return out, err
}

// AccountEmail is the signed-in account's own email address and its state.
func (c *Client) AccountEmail(ctx context.Context) (EmailView, error) {
	var out EmailView
	_, err := c.do(ctx, http.MethodGet, "/v1/account/email", c.Token, nil, &out)
	return out, err
}

// SetAccountEmail sets the signed-in account's address, unverified, with a
// current authenticator code; the server mails it a verification code.
func (c *Client) SetAccountEmail(ctx context.Context, req EmailRequest) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/account/email", c.Token, req, nil)
	return err
}

// VerifyAccountEmail verifies the signed-in account's address with the
// mailed code (or the link's token).
func (c *Client) VerifyAccountEmail(ctx context.Context, req EmailVerifyRequest) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/account/email/verify", c.Token, req, nil)
	return err
}

// PlatformOrgs lists every organisation's names, members, apps with their
// state and counts (operators only).
func (c *Client) PlatformOrgs(ctx context.Context) ([]PlatformOrg, error) {
	var out []PlatformOrg
	_, err := c.do(ctx, http.MethodGet, "/v1/platform/orgs", c.Token, nil, &out)
	return out, err
}

// PlatformNodes lists every node of the box with the organisations it is
// granted to (operators only).
func (c *Client) PlatformNodes(ctx context.Context) ([]PlatformNode, error) {
	var out []PlatformNode
	_, err := c.do(ctx, http.MethodGet, "/v1/platform/nodes", c.Token, nil, &out)
	return out, err
}

// PlatformOverview is the box at once: every node's figures, the totals and
// what needs attention (operators only).
func (c *Client) PlatformOverview(ctx context.Context) (PlatformOverview, error) {
	var out PlatformOverview
	_, err := c.do(ctx, http.MethodGet, "/v1/platform/overview", c.Token, nil, &out)
	return out, err
}

// PlatformNode is node (by name) with each organisation's volume use there
// and its last image cleanup (operators only).
func (c *Client) PlatformNode(ctx context.Context, node string) (PlatformNodeDetail, error) {
	var out PlatformNodeDetail
	_, err := c.do(ctx, http.MethodGet, "/v1/platform/nodes/"+seg(node), c.Token, nil, &out)
	return out, err
}

// GrantNode lets organisation org (a slug) use node (operators only). An
// older server answers nothing: the result is then empty.
func (c *Client) GrantNode(ctx context.Context, node, org string) (NodeGrantResult, error) {
	var out NodeGrantResult
	_, err := c.do(ctx, http.MethodPut, "/v1/platform/nodes/"+seg(node)+"/grants/"+seg(org), c.Token, nil, &out)
	return out, err
}

// PlatformCleanup lists each node's image cleanup: its pending requests
// and latest runs (operators only).
func (c *Client) PlatformCleanup(ctx context.Context) ([]NodeCleanupView, error) {
	var out []NodeCleanupView
	_, err := c.do(ctx, http.MethodGet, "/v1/platform/cleanup", c.Token, nil, &out)
	return out, err
}

// RequestCleanup asks node (by name) to clean up its images now and
// returns the request's id (operators only).
func (c *Client) RequestCleanup(ctx context.Context, node string) (string, error) {
	var out CleanupRequested
	_, err := c.do(ctx, http.MethodPost, "/v1/platform/cleanup/"+seg(node), c.Token, nil, &out)
	return out.Request, err
}

// Encryption is what is encrypted at rest on the box and what is left to
// do (operators only).
func (c *Client) Encryption(ctx context.Context) (EncryptionView, error) {
	var out EncryptionView
	_, err := c.do(ctx, http.MethodGet, "/v1/platform/encryption", c.Token, nil, &out)
	return out, err
}

// PlatformHosts lists every assigned host with its organisation
// (operators only).
func (c *Client) PlatformHosts(ctx context.Context) ([]PlatformHost, error) {
	var out []PlatformHost
	_, err := c.do(ctx, http.MethodGet, "/v1/platform/hosts", c.Token, nil, &out)
	return out, err
}

// AssignHost assigns host (with req.Subtree, every name under it) to
// organisation req.Org (operators only).
func (c *Client) AssignHost(ctx context.Context, host string, req HostAssignRequest) (PlatformHost, error) {
	var out PlatformHost
	_, err := c.do(ctx, http.MethodPut, "/v1/platform/hosts/"+seg(host), c.Token, req, &out)
	return out, err
}

// UnassignHost ends host's assignment (operators only); refused while an
// app of its organisation serves it.
func (c *Client) UnassignHost(ctx context.Context, host string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/platform/hosts/"+seg(host), c.Token, nil, nil)
	return err
}

// RevokeNodeGrant takes node away from organisation org (operators only);
// refused while the organisation still uses it.
func (c *Client) RevokeNodeGrant(ctx context.Context, node, org string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/platform/nodes/"+seg(node)+"/grants/"+seg(org), c.Token, nil, nil)
	return err
}

// Accounts lists every account (operators only).
func (c *Client) Accounts(ctx context.Context) ([]AccountView, error) {
	var out []AccountView
	_, err := c.do(ctx, http.MethodGet, "/v1/platform/accounts", c.Token, nil, &out)
	return out, err
}

// SetOperator turns an account's operator flag on or off, for reason.
func (c *Client) SetOperator(ctx context.Context, account string, on bool, reason string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/platform/accounts/"+seg(account)+"/operator", c.Token,
		OperatorRequest{On: on, Reason: reason}, nil)
	return err
}

// UnlockAccount clears an account's failed sign-ins, for reason.
func (c *Client) UnlockAccount(ctx context.Context, account, reason string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/platform/accounts/"+seg(account)+"/unlock", c.Token,
		AccountReasonRequest{Reason: reason}, nil)
	return err
}

// ResetTOTP resets an account's TOTP (a lost device), for reason: its
// sessions and tokens end.
func (c *Client) ResetTOTP(ctx context.Context, account, reason string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/platform/accounts/"+seg(account)+"/reset-totp", c.Token,
		AccountReasonRequest{Reason: reason}, nil)
	return err
}

// PlatformAudit lists the platform log, newest last (operators only).
func (c *Client) PlatformAudit(ctx context.Context, q AuditQuery) ([]AuditEntry, error) {
	var all []AuditEntry
	for {
		res, err := c.platformAuditPage(ctx, q)
		if err != nil {
			return nil, err
		}
		all = append(all, res.Entries...)
		if q.Limit != 0 || !res.More || len(res.Entries) == 0 {
			return all, nil
		}
		if last := res.Entries[len(res.Entries)-1].Seq; q.Newest {
			q.Before = last
		} else {
			q.After = last
		}
	}
}

func (c *Client) platformAuditPage(ctx context.Context, q AuditQuery) (*AuditResponse, error) {
	v := url.Values{}
	for k, s := range map[string]string{"action": q.Action, "target": q.Target, "actor": q.Actor, "source": q.Source} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if q.Newest {
		v.Set("order", "desc")
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	if q.Before > 0 {
		v.Set("before", strconv.FormatInt(q.Before, 10))
	}
	if q.After > 0 {
		v.Set("after", strconv.FormatInt(q.After, 10))
	}
	path := "/v1/platform/audit"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	var out AuditResponse
	_, err := c.do(ctx, http.MethodGet, path, c.Token, nil, &out)
	return &out, err
}

// PS lists the organisation's containers across its nodes (the apps the
// token may read), narrowed by f.
func (c *Client) PS(ctx context.Context, f PSFilter) ([]PSRow, error) {
	return c.ps(ctx, "/v1/ps", f)
}

// PlatformPS lists the containers of every organisation (operators only).
func (c *Client) PlatformPS(ctx context.Context, f PSFilter) ([]PSRow, error) {
	return c.ps(ctx, "/v1/platform/ps", f)
}

func (c *Client) ps(ctx context.Context, path string, f PSFilter) ([]PSRow, error) {
	q := url.Values{}
	if f.App != "" {
		q.Set("app", f.App)
	}
	if f.Node != "" {
		q.Set("node", f.Node)
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out []PSRow
	_, err := c.do(ctx, http.MethodGet, path, c.Token, nil, &out)
	return out, err
}

// The channel paths: an organisation's, and the box's (operators').
const (
	orgChannelsPath = "/v1/notify/channels"
	boxChannelsPath = "/v1/platform/notify/channels"
)

// NotifyChannels lists the organisation's notification channels (never a
// URL or secret).
func (c *Client) NotifyChannels(ctx context.Context) ([]ChannelView, error) {
	return c.channels(ctx, orgChannelsPath)
}

// CreateChannel adds a channel; a webhook's answer carries its signing
// secret, shown only here.
func (c *Client) CreateChannel(ctx context.Context, req ChannelRequest) (ChannelCreated, error) {
	return c.createChannel(ctx, orgChannelsPath, req)
}

// UpdateChannel renames a channel, replaces its URL, or turns it on or off.
func (c *Client) UpdateChannel(ctx context.Context, name string, req ChannelUpdate) error {
	return c.updateChannel(ctx, orgChannelsPath, name, req)
}

// DeleteChannel removes a channel no rule sends to.
func (c *Client) DeleteChannel(ctx context.Context, name string) error {
	return c.deleteChannel(ctx, orgChannelsPath, name)
}

// TestChannel sends a test message through a channel.
func (c *Client) TestChannel(ctx context.Context, name string) (ChannelTestResult, error) {
	return c.testChannel(ctx, orgChannelsPath, name)
}

// RotateWebhookSecret replaces a webhook channel's signing secret and
// returns the new one, shown only here.
func (c *Client) RotateWebhookSecret(ctx context.Context, name string) (string, error) {
	return c.rotateWebhookSecret(ctx, orgChannelsPath, name)
}

// BoxChannels lists the box's notification channels (never a URL or
// secret). Operator only.
func (c *Client) BoxChannels(ctx context.Context) ([]ChannelView, error) {
	return c.channels(ctx, boxChannelsPath)
}

// CreateBoxChannel adds a box channel; a webhook's answer carries its
// signing secret, shown only here.
func (c *Client) CreateBoxChannel(ctx context.Context, req ChannelRequest) (ChannelCreated, error) {
	return c.createChannel(ctx, boxChannelsPath, req)
}

// UpdateBoxChannel renames a box channel, replaces its URL, or turns it on
// or off.
func (c *Client) UpdateBoxChannel(ctx context.Context, name string, req ChannelUpdate) error {
	return c.updateChannel(ctx, boxChannelsPath, name, req)
}

// DeleteBoxChannel removes a box channel.
func (c *Client) DeleteBoxChannel(ctx context.Context, name string) error {
	return c.deleteChannel(ctx, boxChannelsPath, name)
}

// TestBoxChannel sends a test message through a box channel.
func (c *Client) TestBoxChannel(ctx context.Context, name string) (ChannelTestResult, error) {
	return c.testChannel(ctx, boxChannelsPath, name)
}

// RotateBoxWebhookSecret replaces a box webhook's signing secret and
// returns the new one, shown only here.
func (c *Client) RotateBoxWebhookSecret(ctx context.Context, name string) (string, error) {
	return c.rotateWebhookSecret(ctx, boxChannelsPath, name)
}

func (c *Client) channels(ctx context.Context, base string) ([]ChannelView, error) {
	var out []ChannelView
	_, err := c.do(ctx, http.MethodGet, base, c.Token, nil, &out)
	return out, err
}

func (c *Client) createChannel(ctx context.Context, base string, req ChannelRequest) (ChannelCreated, error) {
	var out ChannelCreated
	_, err := c.do(ctx, http.MethodPost, base, c.Token, req, &out)
	return out, err
}

func (c *Client) updateChannel(ctx context.Context, base, name string, req ChannelUpdate) error {
	_, err := c.do(ctx, http.MethodPatch, base+"/"+seg(name), c.Token, req, nil)
	return err
}

func (c *Client) deleteChannel(ctx context.Context, base, name string) error {
	_, err := c.do(ctx, http.MethodDelete, base+"/"+seg(name), c.Token, nil, nil)
	return err
}

func (c *Client) testChannel(ctx context.Context, base, name string) (ChannelTestResult, error) {
	var out ChannelTestResult
	_, err := c.do(ctx, http.MethodPost, base+"/"+seg(name)+"/test", c.Token, nil, &out)
	return out, err
}

func (c *Client) rotateWebhookSecret(ctx context.Context, base, name string) (string, error) {
	var out WebhookSecretResponse
	if _, err := c.do(ctx, http.MethodPost, base+"/"+seg(name)+"/secret", c.Token, nil, &out); err != nil {
		return "", err
	}
	return out.WebhookSecret, nil
}

// NotifyRules lists the organisation's notification rules the caller sees.
func (c *Client) NotifyRules(ctx context.Context) ([]RuleView, error) {
	var out []RuleView
	_, err := c.do(ctx, http.MethodGet, "/v1/notify/rules", c.Token, nil, &out)
	return out, err
}

// SaveRule sets the rule called name, whole.
func (c *Client) SaveRule(ctx context.Context, name string, req RuleRequest) (RuleView, error) {
	var out RuleView
	_, err := c.do(ctx, http.MethodPut, "/v1/notify/rules/"+seg(name), c.Token, req, &out)
	return out, err
}

// DeleteRule removes the rule called name.
func (c *Client) DeleteRule(ctx context.Context, name string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/notify/rules/"+seg(name), c.Token, nil, nil)
	return err
}

// Notifications lists the caller's notifications, newest first, narrowed
// by q.
func (c *Client) Notifications(ctx context.Context, q InboxQuery) ([]Notification, error) {
	v := url.Values{}
	if q.Unread {
		v.Set("unread", "true")
	}
	for k, s := range map[string]string{"org": q.Org, "kind": q.Kind, "app": q.App, "severity": q.Severity, "before_id": q.BeforeID} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if !q.Before.IsZero() {
		v.Set("before", q.Before.UTC().Format(time.RFC3339Nano))
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	path := "/v1/notifications"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	var out []Notification
	_, err := c.do(ctx, http.MethodGet, path, c.Token, nil, &out)
	return out, err
}

// UnreadCount is how many of the caller's notifications are unread.
func (c *Client) UnreadCount(ctx context.Context) (int, error) {
	var out UnreadResponse
	_, err := c.do(ctx, http.MethodGet, "/v1/notifications/unread", c.Token, nil, &out)
	return out.Unread, err
}

// MarkRead marks the caller's notifications read: req.IDs, or all.
func (c *Client) MarkRead(ctx context.Context, req MarkReadRequest) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/notifications/read", c.Token, req, nil)
	return err
}

// Mutes lists the caller's mutes in force in the organisation.
func (c *Client) Mutes(ctx context.Context) ([]MuteView, error) {
	var out []MuteView
	_, err := c.do(ctx, http.MethodGet, "/v1/notify/mutes", c.Token, nil, &out)
	return out, err
}

// SetMute mutes a kind, an app, or both.
func (c *Client) SetMute(ctx context.Context, req MuteRequest) (MuteView, error) {
	var out MuteView
	_, err := c.do(ctx, http.MethodPost, "/v1/notify/mutes", c.Token, req, &out)
	return out, err
}

// DeleteMute removes one of the caller's mutes.
func (c *Client) DeleteMute(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/notify/mutes/"+seg(id), c.Token, nil, nil)
	return err
}
