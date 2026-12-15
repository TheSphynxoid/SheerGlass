package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// Every code has one status, no code is listed twice, and a general code
// is what its status gives.
func TestCodesAreUniqueAndMatchTheirStatus(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Codes {
		if seen[c.Code] {
			t.Errorf("code %q listed twice", c.Code)
		}
		seen[c.Code] = true
		if c.Code == "" || strings.ToLower(c.Code) != c.Code || strings.ContainsAny(c.Code, " -") {
			t.Errorf("code %q: want lowercase snake_case", c.Code)
		}
		if http.StatusText(c.Status) == "" {
			t.Errorf("code %q: status %d is no HTTP status", c.Code, c.Status)
		}
	}
	for _, status := range []int{400, 401, 403, 404, 409, 410, 413, 429, 500, 502} {
		code := statusCode(status)
		if !seen[code] {
			t.Errorf("status %d gives %q, which Codes does not list", status, code)
		}
		if got := codeStatus(code); got != status {
			t.Errorf("status %d gives %q, listed with status %d", status, code, got)
		}
	}
	for _, k := range []Kind{KindInvalid, KindNotFound, KindConflict, KindForbidden, KindUnavailable, KindRateLimited} {
		if _, body := errorAnswer(&ServiceError{Kind: k, Message: "m"}); codeStatus(body.Code) != k.status() {
			t.Errorf("kind %d answers code %q of another status", k, body.Code)
		}
	}
}

// codeStatus is code's status in Codes (0 when it is not listed).
func codeStatus(code string) int {
	for _, c := range Codes {
		if c.Code == code {
			return c.Status
		}
	}
	return 0
}

// A service error carries its specific code, or its kind's general one;
// an internal error carries internal and nothing of its text.
func TestErrorAnswerCarriesTheCode(t *testing.T) {
	cases := []struct {
		err        error
		status     int
		code, text string
	}{
		{serviceErr(KindNotFound, "app %q not found", "x"), 404, CodeNotFound, `app "x" not found`},
		{serviceErrCode(KindConflict, CodeRetry, "deploy again"), 409, CodeRetry, "deploy again"},
		{&ServiceError{Kind: KindConflict, Code: CodePlanChanged, Message: "planned"}, 409, CodePlanChanged, "planned"},
		{errors.New("store: secret-looking detail"), 500, CodeInternal, "internal error"},
		{&ServiceError{Message: "zero kind"}, 500, CodeInternal, "internal error"},
	}
	for _, c := range cases {
		status, body := errorAnswer(c.err)
		if status != c.status || body.Code != c.code || body.Error != c.text {
			t.Errorf("%v: answered %d %+v, want %d %q %q", c.err, status, body, c.status, c.code, c.text)
		}
		want := c.code
		if _, ok := c.err.(*ServiceError); !ok {
			want = "" // CodeOf knows only answers and service errors
		}
		if got := CodeOf(c.err); got != want {
			t.Errorf("CodeOf(%v) = %q, want %q", c.err, got, want)
		}
		if s, msg := ErrorStatus(c.err); s != c.status || msg != c.text {
			t.Errorf("ErrorStatus(%v) = %d %q", c.err, s, msg)
		}
	}
}

// rawError sends method path with token and decodes the error answer.
func rawError(t *testing.T, h http.Handler, method, path, token string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(method, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s %s: %d %q is no JSON", method, path, w.Code, w.Body)
	}
	return w.Code, body
}

// An unknown route answers unknown_route, a route that refuses answers
// its own code, and a node route hidden on the public surface answers as
// an unknown route.
func TestErrorAnswersOnTheWire(t *testing.T) {
	f := newFixture(t, 0)
	h := f.srv.Handler()
	if status, body := rawError(t, h, "GET", "/v1/no-such-route", ""); status != 404 || body["code"] != CodeUnknownRoute {
		t.Errorf("unknown route: %d %v", status, body)
	}
	if status, body := rawError(t, h, "GET", "/v1/status", ""); status != 401 || body["code"] != CodeUnauthenticated {
		t.Errorf("no token: %d %v", status, body)
	}
	if status, body := rawError(t, h, "GET", "/v1/apps/nope", f.owner.Token); status != 404 || body["code"] != CodeNotFound {
		t.Errorf("unknown app: %d %v", status, body)
	}
	pub := withClient(NewServer(f.srv.Service(), PublicSurface(nil)).Handler())
	if status, body := rawError(t, pub, "GET", "/v1/nodes/x1/assignment", ""); status != 404 || body["code"] != CodeUnknownRoute {
		t.Errorf("hidden node route: %d %v", status, body)
	}
	if status, body := rawError(t, pub, "GET", "/v1/zones", ""); status != 404 || body["code"] != CodeUnknownRoute {
		t.Errorf("private route on public: %d %v", status, body)
	}
}

// The client reads the code; an answer from a server older than codes has
// none, and its approval_required is still read from the text.
func TestClientReadsTheCode(t *testing.T) {
	answers := map[string]string{
		"/coded":   `{"error":"the app changed","code":"plan_changed"}`,
		"/legacy":  `{"error":"the app changed"}`,
		"/held":    `{"error":"approval needed","code":"approval_required","approval_id":"h1","approval_url":"https://sg.example.com/approvals/h1"}`,
		"/oldheld": `{"error":"approval_required","approval_id":"h2","approval_url":"https://sg.example.com/approvals/h2"}`,
	}
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := http.StatusConflict
		if strings.HasSuffix(r.URL.Path, "held") {
			status = http.StatusForbidden
		}
		w.WriteHeader(status)
		io.WriteString(w, answers[r.URL.Path])
	}))
	defer hs.Close()
	c := testClient(t, hs.URL, "t")
	ctx := context.Background()
	_, err := c.do(ctx, "GET", "/coded", c.Token, nil, nil)
	if CodeOf(err) != CodePlanChanged {
		t.Errorf("coded: %v (code %q)", err, CodeOf(err))
	}
	_, err = c.do(ctx, "GET", "/legacy", c.Token, nil, nil)
	if CodeOf(err) != "" {
		t.Errorf("legacy: code %q, want none", CodeOf(err))
	}
	for path, id := range map[string]string{"/held": "h1", "/oldheld": "h2"} {
		_, err = c.do(ctx, "GET", path, c.Token, nil, nil)
		var ae *Error
		if !errors.As(err, &ae) || ae.held == nil || ae.held.ID != id {
			t.Errorf("%s: %v, want held %s", path, err, id)
		}
	}
}

// /v1/info names the API version, the capabilities, and the routes the
// listener that answered serves.
func TestInfoNamesCapabilitiesAndRoutes(t *testing.T) {
	f := newFixture(t, 0)
	ctx := context.Background()
	info, err := f.owner.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.API != APIVersion || !slices.Contains(info.Capabilities, "error_codes") || !slices.IsSorted(info.Capabilities) {
		t.Errorf("info = api %d capabilities %v", info.API, info.Capabilities)
	}
	if !slices.Equal(info.Routes, Routes()) {
		t.Errorf("private routes = %d, want all %d", len(info.Routes), len(Routes()))
	}
	for _, nodes := range []bool{false, true} {
		pub := testClient(t, "", f.owner.Token)
		hs := httptest.NewServer(withClient(NewServer(f.srv.Service(), PublicSurface(func() bool { return nodes })).Handler()))
		pub.BaseURL = hs.URL
		info, err := pub.Info(ctx)
		hs.Close()
		if err != nil {
			t.Fatal(err)
		}
		for _, rt := range routeTable {
			want := rt.class == ClassPublic || (nodes && rt.class == ClassNode)
			if got := slices.Contains(info.Routes, rt.pattern); got != want {
				t.Errorf("public (nodes %v): %s listed %v, want %v", nodes, rt.pattern, got, want)
			}
		}
	}
}
