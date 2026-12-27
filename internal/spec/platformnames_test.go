package spec_test

import (
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// platformNameRe is a whole string literal that names, or could name, one
// of SheerGlass's own Docker objects.
var platformNameRe = regexp.MustCompile(`^sg-[a-z0-9][a-z0-9_.-]*$`)

// platformNames lists every name of SheerGlass's own: each string literal
// of the code that is one (sg-otel, sg-caddy, sg-edge and the rest), and
// the containers, aliases and networks the platform's builders make.
func platformNames(t *testing.T) []string {
	t.Helper()
	set := map[string]bool{}
	for _, dir := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var s scanner.Scanner
			fset := token.NewFileSet()
			s.Init(fset.AddFile(path, -1, len(src)), src, nil, 0)
			for {
				_, tok, lit := s.Scan()
				if tok == token.EOF {
					break
				}
				if tok != token.STRING {
					continue
				}
				if v, err := strconv.Unquote(lit); err == nil && platformNameRe.MatchString(v) {
					set[v] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	tel := config.TelemetryConf{Node: "box",
		Images:           map[string]string{"otel": "o:1", "victoriametrics": "vm:1", "victorialogs": "vl:1"},
		MetricsRetention: "30d", LogsRetention: "14d", VMPort: 18428, VLPort: 19428}
	appNet := names.Object("aa", "shop", "default")
	tcs, tnets, tvols, err := telemetry.Platform(tel, "default", "d-1", "box",
		[]telemetry.AppNet{{Name: appNet, Org: "acme", App: "shop"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	ing := config.IngressConf{Node: "box", EdgeSubnet: "172.30.0.0/24", LocalPort: 18080,
		CaddyImage: "caddy:2", CloudflaredImage: "cloudflare/cloudflared:1"}
	ics, inets, err := ingress.Platform(ing, "default", "d-1", nil, []string{appNet}, "token", nil, true, ingress.PlatformOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range slices.Concat(tcs, ics) {
		set[c.Name] = true
		for _, a := range c.Aliases {
			set[a] = true
		}
	}
	for _, n := range slices.Concat(tnets, inets) {
		set[n.Name] = true
	}
	for _, v := range tvols {
		set[v.Name] = true
	}
	// An app's own objects are SheerGlass's names too: an alias of another
	// app's container's name would draw what is sent to that container.
	set[names.Object("aa", "shop", "web")] = true
	set[names.Run("aa", "shop", "rn-0123abcd")] = true
	for _, n := range []string{telemetry.OtelName, telemetry.VMName, telemetry.VLName, telemetry.Network,
		ingress.CaddyName, ingress.CloudflaredName, ingress.EdgeNetwork, ingress.CaddyPublicName, ingress.CaddyPublicVolume} {
		if !set[n] {
			t.Errorf("the scan of the code missed the platform name %q", n)
		}
	}
	return slices.Sorted(func(yield func(string) bool) {
		for n := range set {
			if !yield(n) {
				return
			}
		}
	})
}

// TestPlatformNamesNotTakenByApps: a service's or resource's name is a DNS
// name on its networks (its alias). A platform container that sits on an
// app's network (sg-otel, sg-caddy) would be answered by an app that took a
// platform name, so no app may take one: every platform name of the code is
// tried as a service and as a resource (the alias it gets), and refused.
func TestPlatformNamesNotTakenByApps(t *testing.T) {
	all := platformNames(t)
	if len(all) < 9 {
		t.Fatalf("only %d platform names found: %v", len(all), all)
	}
	sizes := []string{"small"}
	for _, n := range all {
		svc := &spec.App{Name: "shop", Services: map[string]spec.Service{n: {Image: "nginx"}}}
		if err := svc.Validate(sizes); err == nil {
			t.Errorf("a service named %q is accepted", n)
		}
		res := &spec.App{Name: "shop", Resources: map[string]spec.Resource{n: {Postgres: "17"}}}
		if err := res.Validate(sizes); err == nil {
			t.Errorf("a resource named %q (its alias) is accepted", n)
		}
	}
	// The rule is the whole prefix: a platform name added later is covered
	// before anyone lists it.
	for _, n := range []string{"sg-victorialogs", "sg-otel", "sg-caddy", "sg-new"} {
		a := &spec.App{Name: "shop", Services: map[string]spec.Service{n: {Image: "nginx"}}}
		if err := a.Validate(sizes); err == nil || !strings.Contains(err.Error(), `"sg-"`) {
			t.Errorf("service %q: err = %v, want the sg- prefix named", n, err)
		}
	}
	// A name that only starts like one is an app's own.
	ok := &spec.App{Name: "shop", Services: map[string]spec.Service{"sgweb": {Image: "nginx"}, "web-sg-x": {Image: "nginx"}}}
	if err := ok.Validate(sizes); err != nil {
		t.Errorf("an ordinary name is refused: %v", err)
	}
}
