package spec

import (
	"fmt"
	"reflect"
	"strings"
)

// SchemaID names the JSON Schema of sheerglass.yaml (docs/sheerglass.schema.json).
const SchemaID = "urn:sheerglass:spec:v1"

// Schema is a JSON Schema (draft 2020-12) of sheerglass.yaml as this
// release reads it: every key, its type, the names and values Validate
// accepts where a pattern or a list says it, and FieldDocs as each key's
// description. It checks the shape of a file; Validate still checks what a
// schema cannot (references, cycles, sizes, one of image or build).
func Schema() map[string]any {
	docs := FieldDocs()
	s := typeSchema(reflect.TypeOf(App{}), "", docs)
	s["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	s["$id"] = SchemaID
	s["title"] = "sheerglass.yaml"
	s["description"] = fmt.Sprintf("An app's spec for SheerGlass, version %d.", Version)
	s["required"] = []string{"name"}
	return s
}

// schemaExtras are the rules Validate enforces that a schema can state,
// keyed as FieldDocs is. A map's "propertyNames" is the rule for its keys.
var schemaExtras = map[string]map[string]any{
	"version":                     {"minimum": 1, "maximum": Version},
	"name":                        {"pattern": nameRe.String()},
	"source":                      {"enum": []string{SourceFile, SourceDashboardOnly}},
	"services":                    {"propertyNames": map[string]any{"pattern": nameRe.String(), "not": platformNameSchema}},
	"services.*.kind":             {"enum": []string{KindService}},
	"services.*.env":              {"propertyNames": map[string]any{"pattern": EnvNameRe.String()}},
	"services.*.secrets.*":        {"pattern": secretNameRe.String()},
	"services.*.update":           {"enum": []string{"", "start-first", "stop-first"}},
	"services.*.placement.arch":   {"enum": []string{"", "amd64", "arm64"}},
	"resources":                   {"propertyNames": map[string]any{"pattern": nameRe.String(), "not": platformNameSchema}},
	"networks":                    {"propertyNames": map[string]any{"pattern": nameRe.String()}},
	"jobs":                        {"propertyNames": map[string]any{"pattern": nameRe.String()}},
	"jobs.*.concurrency":          {"enum": []string{ConcurrencyForbid, ConcurrencyReplace, ConcurrencyAllow}},
	"jobs.*.secrets.*":            {"pattern": secretNameRe.String()},
	"jobs.*.env":                  {"propertyNames": map[string]any{"pattern": EnvNameRe.String()}},
	"services.*.mounts":           {"propertyNames": map[string]any{"pattern": "^/"}},
	"resources.*.backup.schedule": {"maxLength": MaxBackupSchedule},
	"resources.*.volume.owner":    {"type": []string{"string", "number", "boolean"}, "pattern": ownerPattern},
	"services.*.limits.cpus":      {"exclusiveMinimum": 0},
	"services.*.limits.memory_mb": {"exclusiveMinimum": 0},
}

func init() {
	for _, l := range []string{"services.*.expose.allow", "routes.*.allow"} {
		schemaExtras[l] = map[string]any{"minItems": 1}
		schemaExtras[l+".*"] = map[string]any{"minProperties": 1}
		schemaExtras[l+".*.ips"] = map[string]any{"minItems": 1, "maxItems": MaxAllowPrefixes, "uniqueItems": true}
		schemaExtras[l+".*.ips.*"] = map[string]any{"pattern": cidrPattern}
		schemaExtras[l+".*.token"] = map[string]any{"pattern": secretNameRe.String()}
		schemaExtras[l+".*.header"] = map[string]any{"type": []string{"string", "number", "boolean"}, "pattern": gateHeaderPattern,
			"minLength": 1, "maxLength": 64}
		schemaExtras[l+".*.tailnet"] = map[string]any{"const": true}
		schemaExtras[l+".*.tailnet_tags"] = map[string]any{"minItems": 1, "maxItems": MaxTailnetTags, "uniqueItems": true}
		schemaExtras[l+".*.tailnet_tags.*"] = map[string]any{"pattern": tailnetTagRe.String()}
	}
	schemaExtras["services.*.expose.tailnet_dns"] = map[string]any{"enum": []string{TailnetDNSPublic}}
	schemaExtras["routes"] = map[string]any{"propertyNames": map[string]any{"pattern": nameRe.String(), "not": platformNameSchema}}
	schemaExtras["routes.*"] = map[string]any{"required": []string{"domain", "port"}}
	schemaExtras["routes.*.port"] = map[string]any{"minimum": 1, "maximum": 65535}
}

// gateHeaderPattern is the form of a token's header as a schema states it
// (headerRe, with at most MaxGateHeaderHyphens hyphens; its length is
// minLength and maxLength).
var gateHeaderPattern = fmt.Sprintf(`^[A-Za-z0-9]*(-[A-Za-z0-9]*){0,%d}$`, MaxGateHeaderHyphens)

// cidrPattern is the form of an address range as an allow list takes it
// (prefixRefused): IPv4 dotted, or IPv6 in lowercase hex without a dotted
// part. An IPv4 range written as IPv6 with a dotted tail
// (::ffff:10.0.0.0/104) fails it; in hex (::ffff:a00:0/104) it passes, and
// Validate refuses it, as it checks host bits and the canonical form.
const cidrPattern = `^([0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}|[0-9a-f:]+/[0-9]{1,3})$`

// ownerPattern is the form of a volume's owner (ParseOwner), as a schema
// states it: uid or uid:gid, decimal.
const ownerPattern = `^[0-9]+(:[0-9]+)?$`

// platformNameSchema matches a name in SheerGlass's own namespace
// (IsPlatformName), which a service or resource may not take.
var platformNameSchema = map[string]any{"pattern": "^" + PlatformPrefix}

var durationType = reflect.TypeOf(Duration(0))

func typeSchema(t reflect.Type, key string, docs map[string]string) map[string]any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	s := map[string]any{}
	if d := docs[key]; d != "" {
		s["description"] = d
	}
	switch {
	case t == durationType:
		s["type"] = "string"
	case t.Kind() == reflect.Struct:
		props := map[string]any{}
		for i := 0; i < t.NumField(); i++ {
			tag := strings.Split(t.Field(i).Tag.Get("yaml"), ",")[0]
			if tag == "" || tag == "-" {
				continue
			}
			props[tag] = typeSchema(t.Field(i).Type, joinPath(key, tag), docs)
		}
		s["type"] = "object"
		s["properties"] = props
		s["additionalProperties"] = false
	case t.Kind() == reflect.Map:
		s["type"] = "object"
		s["additionalProperties"] = typeSchema(t.Elem(), joinPath(key, "*"), docs)
	case t.Kind() == reflect.Slice:
		s["type"] = "array"
		s["items"] = typeSchema(t.Elem(), joinPath(key, "*"), docs)
	case t.Kind() == reflect.String:
		s["type"] = "string"
	case t.Kind() == reflect.Bool:
		s["type"] = "boolean"
	case t.Kind() >= reflect.Int && t.Kind() <= reflect.Uint64:
		s["type"] = "integer"
	case t.Kind() == reflect.Float32 || t.Kind() == reflect.Float64:
		s["type"] = "number"
	default:
		panic(fmt.Sprintf("spec schema: no JSON type for %s (%s)", key, t))
	}
	for k, v := range schemaExtras[key] {
		s[k] = v
	}
	// YAML reads 17, 8080 or true as a number or a boolean, and the spec
	// takes them as text where it wants text (postgres: 17, an env value
	// PORT: 8080). A field with a list or a pattern of its own stays text.
	if s["type"] == "string" && s["enum"] == nil && s["pattern"] == nil {
		s["type"] = []string{"string", "number", "boolean"}
	}
	return s
}
