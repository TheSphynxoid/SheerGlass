package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"
)

// maskedSecret stands for a secret field's value in the request a person
// is shown.
const maskedSecret = "••••"

// canonicalRequest renders req in one fixed form: method, pattern, path
// values and query (sorted), and the body as JSON with sorted keys and no
// insignificant whitespace. It returns that form with each secret field's
// value shown as "••••" (masked: what a person sees and the store keeps)
// and the SHA-256 of the same form with each such value replaced by
// {"sha256":"<hex of the value's SHA-256>"} (hash: what a ticket is bound
// to). No secret value is in either; changing one changes the hash.
// secretFields are JSON paths, "a.b" for key b of object a; a key may
// itself contain dots ("values.cloudflare.api_token"). A body that is not
// JSON is not shown, only hashed as raw bytes. The hash leaves the server only
// keyed (store.PutHold): in the clear, it would let a reader test a guess.
func canonicalRequest(req HeldRequest, secretFields []string) (masked json.RawMessage, hash string, err error) {
	return canonicalShown(req, secretFields, nil)
}

// heldForm is canonicalRequest of req as risk says it is held: its secret
// fields masked and hashed, and its fields shown in part (Risk.Shown)
// shown as their functions make them, hashed whole.
func heldForm(req HeldRequest, risk Risk) (masked json.RawMessage, hash string, err error) {
	return canonicalShown(req, risk.SecretFields, risk.Shown)
}

// canonicalShown is canonicalRequest, with each field of shown (a JSON path,
// as secretFields) shown as its function makes it and hashed whole.
func canonicalShown(req HeldRequest, secretFields []string, shown map[string]func(any) any) (masked json.RawMessage, hash string, err error) {
	build := func(secret func(v any) any, raw func([]byte) string, part bool) (json.RawMessage, error) {
		path := map[string]string{}
		for k, v := range req.Path {
			path[k] = v
		}
		query := map[string][]string{}
		for k, vs := range req.Query {
			c := append([]string(nil), vs...)
			slices.Sort(c)
			query[k] = c
		}
		doc := map[string]any{"method": req.Method, "pattern": req.Pattern, "path": path, "query": query}
		if len(bytes.TrimSpace(req.Body)) > 0 {
			var body any
			dec := json.NewDecoder(bytes.NewReader(req.Body))
			dec.UseNumber()
			if dec.Decode(&body) == nil && !dec.More() {
				for _, f := range secretFields {
					body = replaceAt(body, strings.Split(f, "."), secret)
				}
				if part {
					for _, f := range slices.Sorted(maps.Keys(shown)) {
						body = replaceAt(body, strings.Split(f, "."), shown[f])
					}
				}
				doc["body"] = body
			} else {
				doc["body_sha256"] = raw(req.Body)
			}
		}
		return marshalCanonical(doc)
	}
	masked, err = build(func(any) any { return maskedSecret }, func([]byte) string { return maskedSecret }, true)
	if err != nil {
		return nil, "", err
	}
	hashed, err := build(func(v any) any {
		b, _ := marshalCanonical(v)
		sum := sha256.Sum256(b)
		return map[string]any{"sha256": hex.EncodeToString(sum[:])}
	}, func(body []byte) string {
		sum := sha256.Sum256(body)
		return hex.EncodeToString(sum[:])
	}, false)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(hashed)
	return masked, hex.EncodeToString(sum[:]), nil
}

// marshalCanonical is json.Marshal without HTML escaping (map keys come out
// sorted).
func marshalCanonical(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// replaceAt replaces the value at path in v (objects only) with fn(value).
// A key may hold dots, so every key that the path starts with is tried.
func replaceAt(v any, path []string, fn func(any) any) any {
	obj, ok := v.(map[string]any)
	if !ok || len(path) == 0 {
		return v
	}
	for key, val := range obj {
		parts := strings.Split(key, ".")
		if len(parts) > len(path) {
			continue
		}
		match := true
		for i, p := range parts {
			if !strings.EqualFold(path[i], p) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		if len(parts) == len(path) {
			obj[key] = fn(val)
		} else {
			obj[key] = replaceAt(val, path[len(parts):], fn)
		}
	}
	return obj
}
