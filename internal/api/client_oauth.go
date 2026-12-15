package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// CLIClientID is the first-party OAuth client the sheerglass CLI uses for
// agent sign-in.
const CLIClientID = cliClientID

// ErrOAuthPublicOnly is the CLI's refusal when the server it talks to is
// the private listener, which does not serve OAuth.
const ErrOAuthPublicOnly = "agent sign-in needs the public entry: set the server to https://<public hostname>"

// DeviceAuthorization is a device authorization answer (RFC 8628 §3.2): the
// code the agent polls with (a secret: never printed) and the code and
// address the person types.
type DeviceAuthorization struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

// oauthPost posts a form to an OAuth endpoint of the server and decodes a
// 200 answer into out; any other answer is an *OAuthError (RFC 6749 §5.2).
// The private listener's 404 hint is reported as ErrOAuthPublicOnly. No
// error carries a request value.
func (c *Client) oauthPost(ctx context.Context, path string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("sheerglassd: decode %s: %w", path, err)
		}
		return nil
	}
	var body struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &body)
	if resp.StatusCode == http.StatusNotFound { // the private listener's hint, or a box without agent access
		return fmt.Errorf("%s", ErrOAuthPublicOnly)
	}
	oe := &OAuthError{Status: resp.StatusCode, Code: body.Error, Description: body.Description}
	if oe.Code == "" {
		oe.Code = http.StatusText(resp.StatusCode)
	}
	if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
		oe.RetryAfter = n
	}
	return oe
}

// StartDevice asks the server for a device code for the CLI client, for
// scope (space-separated), limited to apps when any are named (one
// resource=app:<name> each, RFC 8707), suggesting label for the access
// (sg_label) when it is not "".
func (c *Client) StartDevice(ctx context.Context, scope string, apps []string, label string) (DeviceAuthorization, error) {
	var out DeviceAuthorization
	v := url.Values{"client_id": {CLIClientID}, "scope": {scope}}
	if label != "" {
		v.Set("sg_label", label)
	}
	for _, a := range apps {
		v.Add("resource", appResource+a)
	}
	err := c.oauthPost(ctx, "/oauth/device_authorization", v, &out)
	return out, err
}

// PollDevice polls the token endpoint with a device code. While the person
// has not decided it answers an *OAuthError (authorization_pending,
// slow_down, access_denied, expired_token).
func (c *Client) PollDevice(ctx context.Context, deviceCode string) (OAuthTokens, error) {
	var out OAuthTokens
	err := c.oauthPost(ctx, "/oauth/token", url.Values{"grant_type": {grantDeviceCode}, "device_code": {deviceCode}, "client_id": {CLIClientID}}, &out)
	return out, err
}

// RefreshOAuth exchanges a refresh token for a new access and refresh token
// (the old refresh token is spent).
func (c *Client) RefreshOAuth(ctx context.Context, refresh string) (OAuthTokens, error) {
	var out OAuthTokens
	err := c.oauthPost(ctx, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {CLIClientID}}, &out)
	return out, err
}
