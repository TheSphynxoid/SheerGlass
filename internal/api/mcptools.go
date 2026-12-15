package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	sheerglass "github.com/TheSphynxoid/sheerglass"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// MCP tools are generated from routeTable (Ruling 20): one tool per route
// an agent may reach, with the input schema the shipped OpenAPI document
// gives its path values, query parameters and body. A tool runs its route
// as the HTTP API would: the route's check, agentGate on the MCP door, then
// dispatchAs.

// mcpTool is one tool: its name, description, input schema and route.
type mcpTool struct {
	Name, Description string
	InputSchema       json.RawMessage
	rt                route
	// path are the route's path values; query its query parameters (name
	// → JSON Schema type); body whether it reads a JSON body; approval
	// whether the tool takes approval_id (the route may be held).
	path     []string
	query    map[string]string
	body     bool
	approval bool
}

// mcpToolNames rename a route's tool where its method's name alone would
// be unclear.
var mcpToolNames = map[string]string{
	"AgentSelf": "whoami",
	"App":       "get_app",
}

// mcpDroppedQuery are query parameters a tool does not offer: a followed
// log read never ends, and a tool answers once.
var mcpDroppedQuery = map[string]map[string]bool{"Logs": {"follow": true}}

// mcpReachable reports whether rt gets a tool: a perm route of the public
// listener, not an operator's or the platform's, whose method is not never
// for agents.
func mcpReachable(rt route) bool {
	_, path, _ := strings.Cut(rt.pattern, " ")
	return rt.access.kind == byPerm && rt.class == ClassPublic && !rt.access.operator() &&
		!strings.HasPrefix(path, "/v1/platform/") && rt.method != "" && !neverForAgents[rt.method]
}

var (
	mcpToolsOnce sync.Once
	mcpToolList  []mcpTool
	mcpToolIndex map[string]int
)

// mcpTools are the tools, built once from routeTable and the shipped
// docs/openapi.json (TestOpenAPIDoc keeps it in step with routeTable). A
// document that does not parse, or a route it lacks, is a build mistake
// the tests catch: it panics.
func mcpTools() []mcpTool {
	mcpToolsOnce.Do(func() {
		b, err := sheerglass.Docs.ReadFile("docs/openapi.json")
		if err != nil {
			panic("api: mcp tools: " + err.Error())
		}
		tools, err := buildMCPTools(b)
		if err != nil {
			panic("api: mcp tools: " + err.Error())
		}
		mcpToolList = tools
		mcpToolIndex = map[string]int{}
		for i, t := range tools {
			mcpToolIndex[t.Name] = i
		}
	})
	return mcpToolList
}

// mcpToolNamed is the tool called name.
func mcpToolNamed(name string) (mcpTool, bool) {
	mcpTools()
	i, ok := mcpToolIndex[name]
	if !ok {
		return mcpTool{}, false
	}
	return mcpToolList[i], true
}

// snakeCase is RunJob as run_job, ProposalByID as proposal_by_id.
func snakeCase(s string) string {
	r := []rune(s)
	var b strings.Builder
	for i, c := range r {
		if unicode.IsUpper(c) && i > 0 && (unicode.IsLower(r[i-1]) || (i+1 < len(r) && unicode.IsLower(r[i+1]))) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(c))
	}
	return b.String()
}

type openAPIDoc struct {
	Paths      map[string]map[string]openAPIOp `json:"paths"`
	Components struct {
		Schemas map[string]json.RawMessage `json:"schemas"`
	} `json:"components"`
}

type openAPIOp struct {
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Parameters  []struct {
		In          string          `json:"in"`
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Required    bool            `json:"required"`
		Schema      json.RawMessage `json:"schema"`
	} `json:"parameters"`
	RequestBody *struct {
		Required bool                                        `json:"required"`
		Content  map[string]struct{ Schema json.RawMessage } `json:"content"`
	} `json:"requestBody"`
}

var componentRef = []byte(`"#/components/schemas/`)

// buildMCPTools makes the tools from routeTable and the OpenAPI document b.
func buildMCPTools(b []byte) ([]mcpTool, error) {
	var doc openAPIDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("openapi.json: %w", err)
	}
	var routes []route
	perMethod := map[string]int{}
	for _, rt := range routeTable {
		if mcpReachable(rt) {
			routes = append(routes, rt)
			perMethod[rt.method]++
		}
	}
	var out []mcpTool
	seen := map[string]string{}
	for _, rt := range routes {
		verb, path, _ := strings.Cut(rt.pattern, " ")
		op, ok := doc.Paths[path][strings.ToLower(verb)]
		if !ok {
			return nil, fmt.Errorf("openapi.json has no %s", rt.pattern)
		}
		name := snakeCase(rt.method)
		if n, ok := mcpToolNames[rt.method]; ok {
			name = n
		}
		if perMethod[rt.method] > 1 { // one method on two routes: the route's verb tells them apart
			name = strings.ToLower(verb) + "_" + name
		}
		if p, dup := seen[name]; dup {
			return nil, fmt.Errorf("tool %s on both %s and %s", name, p, rt.pattern)
		}
		seen[name] = rt.pattern
		t := mcpTool{Name: name, rt: rt, query: map[string]string{}, approval: !MethodReads[rt.method]}
		props := map[string]json.RawMessage{}
		var required []string
		for _, prm := range op.Parameters {
			s, err := withDescription(prm.Schema, prm.Description)
			if err != nil {
				return nil, fmt.Errorf("%s: parameter %s: %w", rt.pattern, prm.Name, err)
			}
			switch prm.In {
			case "path":
				t.path = append(t.path, prm.Name)
				required = append(required, prm.Name)
			case "query":
				if mcpDroppedQuery[rt.method][prm.Name] {
					continue
				}
				var typ struct {
					Type string `json:"type"`
				}
				_ = json.Unmarshal(prm.Schema, &typ)
				t.query[prm.Name] = typ.Type
				if prm.Required {
					required = append(required, prm.Name)
				}
			default:
				continue // a header: no tool sets one
			}
			props[prm.Name] = s
		}
		if rb := op.RequestBody; rb != nil {
			c, ok := rb.Content["application/json"]
			if !ok {
				return nil, fmt.Errorf("%s: a body that is not JSON", rt.pattern)
			}
			s, err := withDescription(c.Schema, "The request body.")
			if err != nil {
				return nil, fmt.Errorf("%s: body: %w", rt.pattern, err)
			}
			t.body = true
			props["body"] = s
			if rb.Required {
				required = append(required, "body")
			}
		}
		if t.approval {
			props["approval_id"] = json.RawMessage(`{"type":"string","description":"The id an earlier call of this tool answered with when the person had to approve it; give it once they have."}`)
		}
		schema := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			sort.Strings(required)
			schema["required"] = required
		}
		raw, err := json.Marshal(schema)
		if err != nil {
			return nil, err
		}
		defs, err := schemaDefs(raw, doc.Components.Schemas)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rt.pattern, err)
		}
		if len(defs) > 0 {
			schema["$defs"] = defs
			if raw, err = json.Marshal(schema); err != nil {
				return nil, err
			}
		}
		t.InputSchema = bytes.ReplaceAll(raw, componentRef, []byte(`"#/$defs/`))
		desc := strings.TrimSpace(op.Summary)
		if d := strings.TrimSpace(op.Description); d != "" {
			desc += " " + d
		}
		if t.approval {
			desc += " A change may wait for the person's approval: the answer then says where they approve it; call the tool again with approval_id once they have."
		}
		t.Description = desc
		out = append(out, t)
	}
	return out, nil
}

// withDescription is schema s with description d (when d is not empty).
// A $ref keeps its sibling description, as JSON Schema 2020-12 allows.
func withDescription(s json.RawMessage, d string) (json.RawMessage, error) {
	if len(s) == 0 {
		s = json.RawMessage(`{}`)
	}
	if d == "" {
		return s, nil
	}
	var m map[string]any
	if err := json.Unmarshal(s, &m); err != nil {
		return nil, err
	}
	m["description"] = d
	return json.Marshal(m)
}

// schemaDefs are the components raw refers to, and those they refer to.
func schemaDefs(raw []byte, components map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	defs := map[string]json.RawMessage{}
	queue := []string{}
	add := func(b []byte) {
		for rest := b; ; {
			i := bytes.Index(rest, componentRef)
			if i < 0 {
				return
			}
			rest = rest[i+len(componentRef):]
			j := bytes.IndexByte(rest, '"')
			if j < 0 {
				return
			}
			name := string(rest[:j])
			if _, ok := defs[name]; !ok {
				defs[name] = nil
				queue = append(queue, name)
			}
		}
	}
	add(raw)
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		c, ok := components[name]
		if !ok {
			return nil, fmt.Errorf("no component %s", name)
		}
		defs[name] = json.RawMessage(bytes.ReplaceAll(c, componentRef, []byte(`"#/$defs/`)))
		add(c)
	}
	return defs, nil
}

// request is the request args (a JSON object) make on t's route, and the
// approval id it carries ("" for none). An unknown argument, a missing
// path value or one of the wrong type is refused.
func (t mcpTool) request(args json.RawMessage) (HeldRequest, string, error) {
	verb, _, _ := strings.Cut(t.rt.pattern, " ")
	req := HeldRequest{Method: verb, Pattern: t.rt.pattern, Path: map[string]string{}, Query: url.Values{}}
	in := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(args)) > 0 && string(bytes.TrimSpace(args)) != "null" {
		dec := json.NewDecoder(bytes.NewReader(args))
		dec.UseNumber()
		if err := dec.Decode(&in); err != nil {
			return HeldRequest{}, "", errors.New("arguments must be a JSON object")
		}
	}
	str := func(k string, v json.RawMessage) (string, error) {
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return "", fmt.Errorf("%s must be a string", k)
		}
		return s, nil
	}
	approval := ""
	for k, v := range in {
		switch {
		case contains(t.path, k):
			s, err := str(k, v)
			if err != nil {
				return HeldRequest{}, "", err
			}
			if s == "" {
				return HeldRequest{}, "", fmt.Errorf("%s must not be empty", k)
			}
			req.Path[k] = s
		case t.query[k] != "" || hasKey(t.query, k):
			s, err := queryValue(k, t.query[k], v)
			if err != nil {
				return HeldRequest{}, "", err
			}
			req.Query.Set(k, s)
		case k == "body" && t.body:
			var buf bytes.Buffer
			if err := json.Compact(&buf, v); err != nil {
				return HeldRequest{}, "", errors.New("body must be JSON")
			}
			req.Body = buf.Bytes()
		case k == "approval_id" && t.approval:
			s, err := str(k, v)
			if err != nil {
				return HeldRequest{}, "", err
			}
			approval = s
		default:
			return HeldRequest{}, "", fmt.Errorf("unknown argument %q", k)
		}
	}
	for _, k := range t.path {
		if req.Path[k] == "" {
			return HeldRequest{}, "", fmt.Errorf("missing argument %q", k)
		}
	}
	return req, approval, nil
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func hasKey(m map[string]string, k string) bool { _, ok := m[k]; return ok }

// queryValue is the query text of argument v of JSON Schema type typ.
func queryValue(k, typ string, v json.RawMessage) (string, error) {
	switch typ {
	case "boolean":
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			return "", fmt.Errorf("%s must be true or false", k)
		}
		return fmt.Sprint(b), nil
	case "integer", "number":
		var n json.Number
		if err := json.Unmarshal(v, &n); err != nil {
			return "", fmt.Errorf("%s must be a number", k)
		}
		return n.String(), nil
	default:
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return "", fmt.Errorf("%s must be a string", k)
		}
		return s, nil
	}
}

// mcpContent is one item of a tool result's content.
type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// mcpResult is a tool's result. rpcErr, when set, is answered as the
// protocol's error instead (an unknown tool, bad arguments); err as an
// internal error.
type mcpResult struct {
	Content           []mcpContent    `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	IsError           bool            `json:"isError"`
	rpcErr            *rpcError
	err               error
}

// textResult is a tool error with text msg.
func textResult(msg string) mcpResult {
	return mcpResult{Content: []mcpContent{{Type: "text", Text: msg}}, IsError: true}
}

// answerResult is a route's answer: its body as the text and, for a JSON
// object answered with success, the structured content too.
func answerResult(rt route, status int, out []byte) mcpResult {
	out = bytes.TrimSpace(out)
	res := mcpResult{Content: []mcpContent{{Type: "text", Text: string(out)}}, IsError: status >= 300}
	if status < 300 && rt.doc.RawOut == "" && len(out) > 0 && out[0] == '{' && json.Valid(out) {
		res.StructuredContent = json.RawMessage(out)
	}
	return res
}

// recorded is a recorder's answer as a result: what a refusal or an error
// the HTTP door would answer reads as on the MCP door.
func recorded(rt route, rec *recorder) mcpResult {
	status, out := rec.result()
	return answerResult(rt, status, out)
}

// callTool runs tool name with args as p: the route's check (an app
// outside the access answers as an unknown app), agentGate on the MCP
// door, then, as the verdict says, dispatchAs (a run, or a hold's ticket
// given as approval_id), a new hold (the text names where the person
// approves it), or the refusal.
func (m *mcpServer) callTool(ctx context.Context, p principal, name string, args json.RawMessage) mcpResult {
	t, ok := mcpToolNamed(name)
	if !ok {
		return mcpResult{rpcErr: &rpcError{Code: rpcInvalidParams, Message: "unknown tool: " + name}}
	}
	req, approval, err := t.request(args)
	if err != nil {
		return mcpResult{rpcErr: &rpcError{Code: rpcInvalidParams, Message: name + ": " + err.Error()}}
	}
	rt := t.rt
	ctx = audit.WithAgent(audit.WithSource(ctx, audit.SourceOAuth), p.clientID, p.clientName, p.grantID, p.agentLabel, p.agentMode)
	a := p.as(ctx)
	app := ""
	if rt.access.check == CheckApp {
		app = req.Path["app"]
	}
	if perm, err := m.s.admits(ctx, a, rt.access, app); err != nil {
		rec := &recorder{h: http.Header{}}
		if code, _ := ErrorStatus(err); code == http.StatusInternalServerError {
			return mcpResult{err: err}
		}
		code, msg := refusal(err, perm)
		if rt.access.isWrite() {
			if err := m.s.service.auditRefusal(ctx, p.org, p.actor(), rt.pattern, perm, app); err != nil {
				return mcpResult{err: err}
			}
		}
		writeError(rec, code, msg)
		return recorded(rt, rec)
	}
	dec, err := m.s.service.agentGate(ctx, a, rt, req, doorMCP)
	if err != nil {
		return mcpResult{err: err}
	}
	switch dec.Verdict {
	case gateRun, gateAuto:
	case gateRefuse:
		if err := m.s.service.auditRefusal(ctx, p.org, p.actor(), rt.pattern, "never for agents", app); err != nil {
			return mcpResult{err: err}
		}
		return textResult(dec.Reason)
	case gateHold:
		if len(req.Body) > maxHeldBody {
			return textResult("request too large for an agent: a request that may need approval carries at most 1 MiB")
		}
		if approval == "" {
			id, url, err := m.s.service.holdRequest(ctx, a, rt, req, dec)
			if errors.Is(err, errHoldCap) {
				return textResult(fmt.Sprintf("too many requests waiting for approval (%d for this access): wait for a decision or let them expire", maxPendingHolds))
			}
			if err != nil {
				return mcpResult{err: err}
			}
			res := textResult(fmt.Sprintf("approval required: %s. Ask the person to approve it at %s, then call the tool again with approval_id %s.",
				strings.TrimSuffix(dec.Reason, "."), url, id))
			sc, _ := json.Marshal(map[string]string{"error": "approval_required", "code": CodeApprovalRequired, "approval_id": id, "approval_url": url})
			res.StructuredContent = sc
			return res
		}
		_, hash, gen, appID, err := m.s.service.holdBasis(ctx, a, req, dec.Risk)
		if err != nil {
			return mcpResult{err: err}
		}
		rec := &recorder{h: http.Header{}}
		if !m.s.useTicket(rec, ctx, p, a, approval, rt.method, hash, gen, appID, time.Now()) {
			return recorded(rt, rec)
		}
	default:
		return mcpResult{err: fmt.Errorf("mcp: verdict %v on the MCP door", dec.Verdict)}
	}
	status, out := m.s.dispatchAs(ctx, p, rt, req)
	return answerResult(rt, status, out)
}
