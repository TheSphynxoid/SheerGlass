package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

var update = flag.Bool("update", false, "rewrite golden files")

// sourcePath resolves rel against this package's source directory.
func sourcePath(t *testing.T, rel string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller information")
	}
	return filepath.Join(filepath.Dir(file), filepath.FromSlash(rel))
}

const (
	vmURL = "http://sg-victoriametrics:8428"
	vlURL = "http://sg-victorialogs:9428"
)

// testNets are two apps of two organisations on one telemetry node.
var testNets = []AppNet{
	{Name: "sg-shop-default", Org: "default", App: "shop"},
	{Name: "sg-f16y37-shop-default", Org: "acme", App: "shop"},
}

func TestCollectorGolden(t *testing.T) {
	got, err := CollectorConfig("box", vmURL, vlURL, testNets, true)
	if err != nil {
		t.Fatal(err)
	}
	golden := sourcePath(t, "testdata/collector.golden.yaml")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("collector config differs from %s (run with -update after checking):\n%s", golden, got)
	}
}

// collector parses the generated config.
type collector struct {
	Receivers  map[string]map[string]any `yaml:"receivers"`
	Processors map[string]map[string]any `yaml:"processors"`
	Exporters  map[string]map[string]any `yaml:"exporters"`
	Service    struct {
		Pipelines map[string]struct {
			Receivers  []string `yaml:"receivers"`
			Processors []string `yaml:"processors"`
			Exporters  []string `yaml:"exporters"`
		} `yaml:"pipelines"`
	} `yaml:"service"`
}

func parseCollector(t *testing.T) collector {
	t.Helper()
	b, err := CollectorConfig("box", vmURL, vlURL, testNets, true)
	if err != nil {
		t.Fatal(err)
	}
	var c collector
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCollectorFiltersManagedOnly(t *testing.T) {
	c := parseCollector(t)
	// Logs come from the fluentd log driver of managed containers only;
	// nothing reads Docker's json logs of every container.
	for name := range c.Receivers {
		if strings.HasPrefix(name, "filelog") {
			t.Errorf("receiver %s reads container log files", name)
		}
	}
	if ff := c.Receivers["fluentforward"]; ff["endpoint"] != "0.0.0.0:24224" {
		t.Errorf("fluentforward = %v", ff)
	}
	// docker_stats sees every container: its metrics keep the managed
	// label as an attribute and a filter drops the rest.
	ds := c.Receivers["docker_stats"]
	labels, _ := ds["container_labels_to_metric_labels"].(map[string]any)
	for _, l := range []string{resolve.LabelManaged, resolve.LabelOrg, resolve.LabelApp, resolve.LabelService, resolve.LabelDeployment} {
		if labels[l] != l {
			t.Errorf("docker_stats does not map label %s: %v", l, labels)
		}
	}
	var dockerPipes int
	for name, p := range c.Service.Pipelines {
		if !slices.Contains(p.Receivers, "docker_stats") {
			continue
		}
		dockerPipes++
		if len(p.Receivers) != 1 {
			t.Errorf("pipeline %s mixes docker_stats with %v: the filter would drop their data", name, p.Receivers)
		}
		if len(p.Processors) == 0 || p.Processors[0] != "filter/managed" {
			t.Errorf("pipeline %s processors = %v, want filter/managed first", name, p.Processors)
		}
	}
	if dockerPipes != 1 {
		t.Errorf("%d pipelines read docker_stats, want 1", dockerPipes)
	}
	f := c.Processors["filter/managed"]
	metrics, _ := f["metrics"].(map[string]any)
	conds, _ := metrics["metric"].([]any)
	if len(conds) != 1 || conds[0] != `resource.attributes["sheerglass.managed"] != "true"` {
		t.Errorf("filter/managed = %v", f)
	}
	// Traces have no store yet: accepted and dropped, never refused.
	for _, n := range testNets {
		if p := c.Service.Pipelines["traces/"+n.Name]; !slices.Equal(p.Receivers, []string{"otlp/" + n.Name}) || !slices.Equal(p.Exporters, []string{"nop"}) {
			t.Errorf("traces pipeline of %s = %+v, want otlp -> nop", n.Name, p)
		}
	}
	// Every stored pipeline stamps the node name.
	for name, p := range c.Service.Pipelines {
		if !slices.Equal(p.Exporters, []string{"nop"}) && !slices.Contains(p.Processors, "resource/node") {
			t.Errorf("pipeline %s does not set host.name", name)
		}
	}
	if got := c.Exporters["prometheusremotewrite"]["endpoint"]; got != vmURL+"/api/v1/write" {
		t.Errorf("metrics exporter endpoint = %v", got)
	}
	if got := c.Exporters["otlphttp/victorialogs"]["logs_endpoint"]; got != vlURL+"/insert/opentelemetry/v1/logs" {
		t.Errorf("logs exporter endpoint = %v", got)
	}
}

// An organisation's id is 16 random hex digits, now and then all of them
// decimal or with one e: the collector must still read it as text, or what
// it stamps is a number that no query for the organisation finds.
func TestCollectorKeepsANumericOrgText(t *testing.T) {
	for _, id := range []string{"8720231123520709", "0000000000000012", "87202311235207e9", "8720e31123520709"} {
		b, err := CollectorConfig("box", vmURL, vlURL, []AppNet{{Name: "sg-shop", Org: id, App: "shop"}}, true)
		if err != nil {
			t.Fatal(err)
		}
		var c collector
		if err := yaml.Unmarshal(b, &c); err != nil {
			t.Fatal(err)
		}
		attrs, _ := c.Processors["resource/sg-shop"]["attributes"].([]any)
		if len(attrs) == 0 {
			t.Fatalf("%s: nothing is stamped", id)
		}
		if org, _ := attrs[0].(map[string]any); org["key"] != resolve.LabelOrg || org["value"] != id {
			t.Errorf("%s: stamps %#v", id, org)
		}
	}
}

func TestCollectorRejectsBadInput(t *testing.T) {
	for _, in := range [][3]string{{"", vmURL, vlURL}, {"box", "", vlURL}, {"box", vmURL, "sg-victorialogs:9428"}} {
		if _, err := CollectorConfig(in[0], in[1], in[2], testNets, true); err == nil {
			t.Errorf("CollectorConfig%q accepted", in)
		}
	}
	for _, nets := range [][]AppNet{
		{{Name: "sg-shop-default", Org: "", App: "shop"}},
		{{Name: "sg-shop-default", Org: "default", App: ""}},
		{{Name: "sg-shop.default", Org: "default", App: "shop"}},
		{{Name: "0.0.0.0", Org: "default", App: "shop"}},
		{{Name: "sg-shop-default:1", Org: "default", App: "shop"}},
		{{Name: "", Org: "default", App: "shop"}},
		{{Name: "sg-shop-default", Org: "default", App: "shop"}, {Name: "sg-shop-default", Org: "acme", App: "shop"}},
	} {
		if _, err := CollectorConfig("box", vmURL, vlURL, nets, true); err == nil {
			t.Errorf("CollectorConfig accepted app networks %+v", nets)
		}
	}
}

// TestCollectorStampsAppFromNetwork: apps' OTLP is received on each app
// network separately, only at sg-otel's address on that network, and what
// arrives is labelled with that network's organisation and app whatever
// the sender set. No receiver of apps' OTLP listens on every address, and
// no pipeline mixes two networks' receivers.
func TestCollectorStampsAppFromNetwork(t *testing.T) {
	c := parseCollector(t)
	for name, r := range c.Receivers {
		if !strings.HasPrefix(name, "otlp") {
			continue
		}
		var net *AppNet
		for i := range testNets {
			if name == "otlp/"+testNets[i].Name {
				net = &testNets[i]
			}
		}
		if net == nil {
			t.Errorf("OTLP receiver %s belongs to no app network", name)
			continue
		}
		protos, _ := r["protocols"].(map[string]any)
		if len(protos) != 2 {
			t.Errorf("%s protocols = %v", name, protos)
		}
		for proto, port := range map[string]int{"grpc": OTLPGRPCPort, "http": OTLPHTTPPort} {
			p, _ := protos[proto].(map[string]any)
			if want := OtelName + "." + net.Name + ":" + strconv.Itoa(port); p["endpoint"] != want {
				t.Errorf("%s %s endpoint = %v, want %s", name, proto, p["endpoint"], want)
			}
		}
	}
	for _, n := range testNets {
		recv := "otlp/" + n.Name
		if _, ok := c.Receivers[recv]; !ok {
			t.Errorf("no OTLP receiver for %s", n.Name)
		}
		stamp := c.Processors["resource/"+n.Name]
		attrs, _ := stamp["attributes"].([]any)
		got := map[string]string{}
		for _, a := range attrs {
			m, _ := a.(map[string]any)
			v, _ := m["value"].(string)
			got[fmt.Sprint(m["key"])] = fmt.Sprint(m["action"]) + " " + v
		}
		want := map[string]string{
			resolve.LabelOrg: "upsert " + n.Org, resolve.LabelApp: "upsert " + n.App,
			resolve.LabelDeployment: "delete ", resolve.LabelManaged: "delete ", resolve.LabelResource: "delete ",
		}
		if !maps.Equal(got, want) {
			t.Errorf("resource/%s = %v, want %v", n.Name, got, want)
		}
		var stored int
		for name, p := range c.Service.Pipelines {
			if !slices.Contains(p.Receivers, recv) {
				continue
			}
			if len(p.Receivers) != 1 {
				t.Errorf("pipeline %s mixes %v", name, p.Receivers)
			}
			if slices.Equal(p.Exporters, []string{"nop"}) {
				continue
			}
			stored++
			if len(p.Processors) == 0 || p.Processors[0] != "resource/"+n.Name {
				t.Errorf("pipeline %s processors = %v, want resource/%s first", name, p.Processors, n.Name)
			}
		}
		if stored != 2 {
			t.Errorf("%d stored pipelines read %s, want 2 (metrics and logs)", stored, recv)
		}
	}
	// With no app network, no OTLP is received at all.
	b, err := CollectorConfig("box", vmURL, vlURL, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("otlp/")) || bytes.Contains(b, []byte("4318")) {
		t.Errorf("config with no app network receives OTLP:\n%s", b)
	}
}

const shopSpec = `name: shop
services:
  web:
    image: nginx:1.27
    env:
      OTEL_SERVICE_NAME: storefront
  worker:
    image: busybox:1
`

func TestPlatformEnvInEnvView(t *testing.T) {
	a, err := spec.Parse([]byte(shopSpec))
	if err != nil {
		t.Fatal(err)
	}
	in := resolve.Input{
		Org: "default", Deployment: "d-1", App: a, Names: names.NewLegacyTable(a.Name, nil),
		Nodes: []store.Node{{ID: "n1", Name: "box", Arch: "amd64", Location: "datacenter", CPUs: 4, MemoryMB: 8192}},
		Sizes: map[string]config.Size{"small": {CPUs: 0.5, MemoryMB: 512}},
		Overrides: []store.Override{
			{Path: "worker.env.OTEL_EXPORTER_OTLP_ENDPOINT", Value: "http://collector.example:4318", Actor: "owner"},
		},
		PlatformEnv: func(service string, _ store.Node) map[string]string { return PlatformEnv("default", "shop", service) },
	}
	view, err := resolve.EnvView(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	get := func(svc, name string) resolve.EnvVar {
		t.Helper()
		for _, v := range view[svc] {
			if v.Name == name {
				return v
			}
		}
		t.Fatalf("%s has no %s: %+v", svc, name, view[svc])
		return resolve.EnvVar{}
	}
	want := resolve.EnvVar{Name: "OTEL_RESOURCE_ATTRIBUTES", Source: resolve.SourcePlatform,
		Value: "sheerglass.org=default,sheerglass.app=shop,sheerglass.service=worker"}
	if v := get("worker", "OTEL_RESOURCE_ATTRIBUTES"); v != want {
		t.Errorf("OTEL_RESOURCE_ATTRIBUTES = %+v, want %+v", v, want)
	}
	if v := get("worker", "OTEL_SERVICE_NAME"); v.Value != "shop-worker" || v.Source != resolve.SourcePlatform {
		t.Errorf("worker OTEL_SERVICE_NAME = %+v", v)
	}
	if v := get("web", "OTEL_EXPORTER_OTLP_ENDPOINT"); v.Value != "http://sg-otel:4318" || v.Source != resolve.SourcePlatform {
		t.Errorf("web OTEL_EXPORTER_OTLP_ENDPOINT = %+v", v)
	}
	// The file and the dashboard override platform values.
	if v := get("web", "OTEL_SERVICE_NAME"); v.Value != "storefront" || v.Source != resolve.SourceFile {
		t.Errorf("web OTEL_SERVICE_NAME = %+v, want the file's value", v)
	}
	if v := get("worker", "OTEL_EXPORTER_OTLP_ENDPOINT"); v.Value != "http://collector.example:4318" ||
		v.Source != resolve.SourceDashboard || !v.Overridden {
		t.Errorf("worker OTEL_EXPORTER_OTLP_ENDPOINT = %+v, want the override", v)
	}
}

var telConf = config.TelemetryConf{
	Node: "box",
	Images: map[string]string{"otel": "otel/opentelemetry-collector-contrib:0.1",
		"victoriametrics": "victoriametrics/victoria-metrics:v1", "victorialogs": "victoriametrics/victoria-logs:v1"},
	MetricsRetention: "30d", LogsRetention: "14d", VMPort: 18428, VLPort: 19428,
}

func byName(cs []model.Container, name string) model.Container {
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	return model.Container{}
}

func TestPlatform(t *testing.T) {
	shop := AppNet{Name: "sg-shop-default", Org: "default", App: "shop"}
	galerie := AppNet{Name: "sg-galerie-default", Org: "default", App: "galerie"}
	cs, nets, vols, err := Platform(telConf, "default", "d-1", "box", []AppNet{shop, galerie, shop}, false)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range cs {
		names = append(names, c.Name)
		if c.Labels[resolve.LabelManaged] != "true" || c.Labels[resolve.LabelApp] != resolve.PlatformApp ||
			c.Labels[resolve.LabelOrg] != "default" || c.Labels[resolve.LabelDeployment] != "d-1" ||
			c.ConfigHash == "" || c.Labels[resolve.LabelConfigHash] != c.ConfigHash {
			t.Errorf("%s labels = %v", c.Name, c.Labels)
		}
		if c.Log != nil {
			t.Errorf("%s ships its own logs to itself: %+v", c.Name, c.Log)
		}
		for _, p := range c.Ports {
			if p.HostIP != "127.0.0.1" {
				t.Errorf("%s publishes on %q, want 127.0.0.1 only", c.Name, p.HostIP)
			}
		}
	}
	if !slices.Equal(names, []string{VMName, VLName, OtelName}) {
		t.Fatalf("containers = %v", names)
	}

	vm := byName(cs, VMName)
	if vm.Image != "victoriametrics/victoria-metrics:v1" || vm.Labels[resolve.LabelService] != "victoriametrics" ||
		!slices.Contains(vm.Cmd, "-retentionPeriod=30d") ||
		!slices.Equal(vm.Ports, []model.PortBinding{{HostIP: "127.0.0.1", HostPort: 18428, ContainerPort: 8428}}) ||
		!slices.Equal(vm.Networks, []string{Network}) {
		t.Errorf("sg-victoriametrics = %+v", vm)
	}
	vl := byName(cs, VLName)
	if vl.Image != "victoriametrics/victoria-logs:v1" || vl.Labels[resolve.LabelService] != "victorialogs" ||
		!slices.Contains(vl.Cmd, "-retentionPeriod=14d") ||
		!slices.Equal(vl.Ports, []model.PortBinding{{HostIP: "127.0.0.1", HostPort: 19428, ContainerPort: 9428}}) {
		t.Errorf("sg-victorialogs = %+v", vl)
	}
	wantVols := []model.VolumeSpec{
		{Name: VMName, Path: "default/_platform/victoriametrics"},
		{Name: VLName, Path: "default/_platform/victorialogs"},
	}
	if !slices.Equal(vols, wantVols) {
		t.Errorf("volumes = %+v", vols)
	}
	for _, c := range []model.Container{vm, vl} {
		if len(c.Mounts) != 1 || c.Mounts[0].Volume != c.Name || c.Mounts[0].HostPath != "" {
			t.Errorf("%s mounts = %+v", c.Name, c.Mounts)
		}
	}

	otel := byName(cs, OtelName)
	if otel.Image != "otel/opentelemetry-collector-contrib:0.1" || otel.Labels[resolve.LabelService] != "otel" ||
		!slices.Equal(otel.Cmd, []string{"--config=" + ConfigPath}) {
		t.Errorf("sg-otel = %+v", otel)
	}
	if !slices.Equal(otel.Networks, []string{Network, "sg-galerie-default", "sg-shop-default"}) ||
		!slices.Equal(otel.Aliases, []string{OtelName}) {
		t.Errorf("sg-otel networks %v aliases %v", otel.Networks, otel.Aliases)
	}
	if !slices.Equal(otel.Mounts, []model.Mount{{HostPath: "/var/run/docker.sock", ContainerPath: "/var/run/docker.sock", ReadOnly: true}}) {
		t.Errorf("sg-otel mounts = %+v", otel.Mounts)
	}
	if !slices.Equal(otel.Ports, []model.PortBinding{{HostIP: "127.0.0.1", HostPort: 24224, ContainerPort: 24224}}) {
		t.Errorf("sg-otel ports = %+v", otel.Ports)
	}
	want, _ := CollectorConfig("box", vmURL, vlURL, []AppNet{galerie, shop}, true)
	if len(otel.Files) != 1 || otel.Files[0].Path != ConfigPath || otel.Files[0].Reload || !bytes.Equal(otel.Files[0].Content, want) {
		t.Errorf("sg-otel files = %+v", otel.Files)
	}
	if !slices.Equal(otel.DependsOn, []string{VMName, VLName}) {
		t.Errorf("sg-otel depends on %v", otel.DependsOn)
	}
	if len(nets) != 1 || nets[0].Name != Network || nets[0].Labels[resolve.LabelApp] != resolve.PlatformApp ||
		nets[0].Labels[resolve.LabelManaged] != "true" {
		t.Errorf("networks = %+v", nets)
	}

	// Another deployment changes no config hash.
	cs2, _, _, err := Platform(telConf, "default", "d-2", "box", []AppNet{galerie, shop}, false)
	if err != nil {
		t.Fatal(err)
	}
	for i := range cs {
		if cs[i].ConfigHash != cs2[i].ConfigHash {
			t.Errorf("%s hash changed with the deployment", cs[i].Name)
		}
	}
	bad := telConf
	bad.Images = map[string]string{"otel": "o"}
	if _, _, _, err := Platform(bad, "default", "d-1", "box", nil, false); err == nil {
		t.Error("Platform accepted missing images")
	}
}

func TestShipLogs(t *testing.T) {
	c := model.Container{Name: "sg-shop-web", Image: "nginx", Labels: map[string]string{resolve.LabelManaged: "true"}}
	if err := resolve.SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	before := c.ConfigHash
	if err := ShipLogs(&c); err != nil {
		t.Fatal(err)
	}
	want := &model.LogConfig{Driver: "fluentd", Opts: map[string]string{
		"fluentd-address": "127.0.0.1:24224",
		"fluentd-async":   "true",
		"tag":             "{{.Name}}",
		"labels":          "sheerglass.org,sheerglass.app,sheerglass.service,sheerglass.deployment",
	}}
	if c.Log == nil || c.Log.Driver != want.Driver || !mapsEqual(c.Log.Opts, want.Opts) {
		t.Errorf("Log = %+v, want %+v", c.Log, want)
	}
	if c.ConfigHash == before || c.Labels[resolve.LabelConfigHash] != c.ConfigHash {
		t.Errorf("hash %s -> %s (label %s): shipping logs must be part of the hash", before, c.ConfigHash, c.Labels[resolve.LabelConfigHash])
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// fakeVL serves VictoriaLogs' query endpoint, recording queries.
func fakeVL(t *testing.T, lines []string) (*httptest.Server, *[]*http.Request) {
	t.Helper()
	var reqs []*http.Request
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs = append(reqs, r.Clone(context.Background()))
		switch r.URL.Path {
		case "/select/logsql/query":
		default:
			http.NotFound(w, r)
			return
		}
		for _, l := range lines {
			io.WriteString(w, l+"\n")
			w.(http.Flusher).Flush()
		}
	}))
	t.Cleanup(hs.Close)
	return hs, &reqs
}

// shopRef is the app shop's containers.
var shopRef = AppRef{Containers: []string{"sg-shop-db", "sg-shop-web"}}

func TestLogs(t *testing.T) {
	hs, reqs := fakeVL(t, []string{
		`{"_time":"2026-12-02T10:00:00Z","_msg":"started","sheerglass.service":"web","sheerglass.app":"shop"}`,
		`{"_time":"2026-12-02T10:00:01Z","_msg":"ready","container_name":"/sg-shop-db"}`,
	})
	q := &Query{LogsURL: hs.URL, HTTP: hs.Client()}
	rc, err := q.Logs(context.Background(), shopRef, LogsFilter{Service: "web"}, 90*time.Minute, time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	want := "2026-12-02T10:00:00Z web started\n2026-12-02T10:00:01Z sg-shop-db ready\n"
	if string(got) != want {
		t.Errorf("logs = %q, want %q", got, want)
	}
	r := (*reqs)[0]
	if r.URL.Path != "/select/logsql/query" {
		t.Errorf("path = %s", r.URL.Path)
	}
	query := r.FormValue("query")
	for _, part := range []string{`"container_name":in("/sg-shop-db","sg-shop-db","/sg-shop-web","sg-shop-web")`, `"sheerglass.service":="web"`, "_time:[2026-12-02T09:30:00Z, 2026-12-02T11:00:00Z)", "sort by (_time)"} {
		if !strings.Contains(query, part) {
			t.Errorf("query %q lacks %s", query, part)
		}
	}

	// No service means the whole app.
	if _, err := q.Logs(context.Background(), shopRef, LogsFilter{}, time.Hour, time.Time{}); err != nil {
		t.Fatal(err)
	}
	r = (*reqs)[1]
	if query := r.FormValue("query"); r.URL.Path != "/select/logsql/query" || strings.Contains(query, "sheerglass.service") || !strings.Contains(query, "_time:[") {
		t.Errorf("whole-app request %s, query %q", r.URL.Path, query)
	}

	// A resource's lines carry no service label: they are its containers'
	// (Docker names them with or without a leading slash).
	if _, err := q.Logs(context.Background(), shopRef, LogsFilter{Containers: []string{"sg-shop-db"}}, time.Hour, time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	query = (*reqs)[2].FormValue("query")
	if want := `"container_name":in("/sg-shop-db","sg-shop-db")`; !strings.Contains(query, want) || strings.Contains(query, "sheerglass.service") {
		t.Errorf("resource query = %q, want %s and no service", query, want)
	}
}

func TestLogsQueryBoundsTime(t *testing.T) {
	hs, reqs := fakeVL(t, nil)
	q := &Query{LogsURL: hs.URL, HTTP: hs.Client()}
	until := time.Date(2026, 12, 8, 12, 0, 0, 0, time.FixedZone("x", 3600)) // 11:00Z in another zone
	rc, err := q.Logs(context.Background(), shopRef, LogsFilter{}, time.Hour, until)
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(rc)
	rc.Close()
	query := (*reqs)[0].FormValue("query")
	if want := "_time:[2026-12-08T10:00:00Z, 2026-12-08T11:00:00Z)"; !strings.Contains(query, want) {
		t.Errorf("query %q lacks %s", query, want)
	}
}

func TestLogsErrorHidesBody(t *testing.T) {
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom: internal detail", http.StatusBadRequest)
	}))
	defer hs.Close()
	q := &Query{LogsURL: hs.URL, HTTP: hs.Client()}
	_, err := q.Logs(context.Background(), shopRef, LogsFilter{}, time.Hour, time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC))
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("err = %v", err)
	}
}

func TestMetrics(t *testing.T) {
	var queries []string
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query" {
			http.NotFound(w, r)
			return
		}
		q := r.FormValue("query")
		queries = append(queries, q)
		var res []map[string]any
		sample := func(svc, res0, v string) map[string]any {
			m := map[string]string{}
			if svc != "" {
				m["sheerglass_service"] = svc
			}
			if res0 != "" {
				m["sheerglass_resource"] = res0
			}
			return map[string]any{"metric": m, "value": []any{1.7e9, v}}
		}
		switch {
		case strings.Contains(q, "container_cpu_usage_total"):
			res = append(res, sample("web", "", "12.5"), sample("", "db", "3"))
		case strings.Contains(q, "container_memory_usage_total"):
			res = append(res, sample("web", "", "1048576"), sample("", "db", "2097152"), sample("new", "", "4096"))
		case strings.Contains(q, "container_restarts"):
			res = append(res, sample("web", "", "2"))
		}
		json.NewEncoder(w).Encode(map[string]any{"status": "success",
			"data": map[string]any{"resultType": "vector", "result": res}})
	}))
	defer hs.Close()
	q := &Query{MetricsURL: hs.URL, HTTP: hs.Client()}
	s, err := q.Metrics(context.Background(), "shop", shopRef)
	if err != nil {
		t.Fatal(err)
	}
	// new has run for too short a time to have a CPU figure: none is told.
	cpu := func(v float64) *float64 { return &v }
	want := Summary{App: "shop", Services: []ServiceMetrics{
		{Resource: "db", CPUPercent: cpu(3), MemoryBytes: 2097152},
		{Service: "new", MemoryBytes: 4096},
		{Service: "web", CPUPercent: cpu(12.5), MemoryBytes: 1048576, Restarts1h: 2},
	}}
	if !reflect.DeepEqual(s, want) {
		got, _ := json.Marshal(s)
		t.Errorf("summary = %s, want %+v", got, want)
	}
	if len(queries) != 3 {
		t.Fatalf("queries = %q", queries)
	}
	for _, q := range queries {
		if !strings.Contains(q, `{container_name=~"^/?(?:sg-shop-db|sg-shop-web)$"}`) || strings.Contains(q, "sheerglass_app") {
			t.Errorf("query %q does not select the app's containers", q)
		}
	}
	if !strings.Contains(queries[2], "[1h]") {
		t.Errorf("restarts query %q is not over 1h", queries[2])
	}
}

// The summary and the graph read CPU from one expression, over the counter
// of nanoseconds used: 100 is one CPU. container_cpu_utilization is an
// average since the container started from v0.150.0 of the collector on.
func TestCPUFromTheCounter(t *testing.T) {
	var asked []string
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.FormValue("query"))
		io.WriteString(w, `{"status":"success","data":{"result":[]}}`)
	}))
	defer hs.Close()
	q := &Query{MetricsURL: hs.URL, HTTP: hs.Client()}
	if _, err := q.Metrics(context.Background(), "shop", shopRef); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Series(context.Background(), "shop", shopRef, time.Hour, time.Minute); err != nil {
		t.Fatal(err)
	}
	c := "container_cpu_usage_total" + MetricsSelector(shopRef) + "[120s]"
	want := "sum by (sheerglass_service, sheerglass_resource) (max by (sheerglass_service, sheerglass_resource, container_name) (" +
		"rate(" + c + ") and (count_over_time(" + c + ") > 1) and (resets(" + c + ") == 0))) / 1e7"
	n := 0
	for _, a := range asked {
		if strings.Contains(a, "container_cpu_utilization") {
			t.Errorf("query %q reads container_cpu_utilization", a)
		}
		if a == want {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d of the queries are %q, want the summary's and the graph's: %q", n, want, asked)
	}
}

func TestNewQueryUsesLoopbackPorts(t *testing.T) {
	q := NewQuery(telConf)
	if q.MetricsURL != "http://127.0.0.1:18428" || q.LogsURL != "http://127.0.0.1:19428" {
		t.Errorf("query = %+v", q)
	}
}

func TestSeries(t *testing.T) {
	var got url.Values
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query_range" {
			http.NotFound(w, r)
			return
		}
		r.ParseForm()
		q := r.FormValue("query")
		if !strings.Contains(q, `{container_name=~"^/?(?:sg-shop-db|sg-shop-web)$"}`) || strings.Contains(q, "sheerglass_app") {
			t.Errorf("query %q does not select the app's containers", q)
		}
		start, _ := strconv.ParseInt(r.FormValue("start"), 10, 64)
		pt := func(i int, v string) []any { return []any{float64(start + int64(i)*60), v} }
		var res []map[string]any
		switch {
		case strings.Contains(q, "container_cpu_usage_total"):
			got = r.Form
			// web has a gap at index 1; db is a resource.
			res = append(res,
				map[string]any{"metric": map[string]string{"sheerglass_service": "web"}, "values": []any{pt(0, "10"), pt(2, "30")}},
				map[string]any{"metric": map[string]string{"sheerglass_resource": "db"}, "values": []any{pt(0, "1")}})
		case strings.Contains(q, "container_memory_usage_total"):
			res = append(res, map[string]any{"metric": map[string]string{"sheerglass_service": "web"}, "values": []any{pt(0, "1024")}})
		}
		json.NewEncoder(w).Encode(map[string]any{"status": "success",
			"data": map[string]any{"resultType": "matrix", "result": res}})
	}))
	defer hs.Close()
	q := &Query{MetricsURL: hs.URL, HTTP: hs.Client()}
	s, err := q.Series(context.Background(), "shop", shopRef, 3*time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	start, _ := strconv.ParseInt(got.Get("start"), 10, 64)
	end, _ := strconv.ParseInt(got.Get("end"), 10, 64)
	if end-start != 180 || got.Get("step") != "60" || end%60 != 0 {
		t.Errorf("start=%d end=%d step=%s", start, end, got.Get("step"))
	}
	if s.App != "shop" || s.Step != 60 || !slices.Equal(s.Times, []int64{start, start + 60, start + 120, start + 180}) {
		t.Fatalf("series = %+v", s)
	}
	web := s.CPU["web"]
	if len(web) != 4 || web[0] != 10 || !math.IsNaN(web[1]) || web[2] != 30 || !math.IsNaN(web[3]) {
		t.Errorf("web cpu = %v", web)
	}
	if db := s.CPU["db"]; len(db) != 4 || db[0] != 1 || !math.IsNaN(db[1]) {
		t.Errorf("db cpu = %v", db)
	}
	if m := s.Memory["web"]; len(m) != 4 || m[0] != 1024 {
		t.Errorf("web memory = %v", m)
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"web":[10,null,30,null]`) {
		t.Errorf("json = %s", b)
	}
	var back Series
	if err := json.Unmarshal(b, &back); err != nil || !math.IsNaN(back.CPU["web"][1]) || back.CPU["web"][2] != 30 {
		t.Errorf("round trip: %v %+v", err, back)
	}
}

func TestSeriesErrorHidesBody(t *testing.T) {
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom: internal detail", http.StatusBadRequest)
	}))
	defer hs.Close()
	q := &Query{MetricsURL: hs.URL, HTTP: hs.Client()}
	_, err := q.Series(context.Background(), "shop", shopRef, time.Hour, time.Minute)
	if err == nil || !strings.Contains(err.Error(), "400") || strings.Contains(err.Error(), "internal detail") {
		t.Fatalf("err = %v", err)
	}
}

// TestCollectorReachesStoresOnTheirNetwork: sg-otel joins every app network
// on the node, and Docker's DNS answers a short name from whichever network
// sorts first, so an app's alias could stand in for a store. The collector
// of an agent that measures the containers (stats=1, v0.20.0 and later)
// names each store with its network (name.network), which no app's alias
// can take. One that keeps the Docker socket keeps its config as it was
// (TestSocketGoesWithTheAgent), so that nothing is recreated.
func TestCollectorReachesStoresOnTheirNetwork(t *testing.T) {
	shop := AppNet{Name: "sg-aa-shop-default", Org: "acme", App: "shop"}
	cs, _, _, err := Platform(telConf, "default", "d-1", "box", []AppNet{shop}, true)
	if err != nil {
		t.Fatal(err)
	}
	otel := byName(cs, OtelName)
	if len(otel.Files) != 1 {
		t.Fatalf("sg-otel files = %+v", otel.Files)
	}
	conf := string(otel.Files[0].Content)
	for _, want := range []string{
		"http://" + VMName + "." + Network + ":" + strconv.Itoa(VMHTTPPort),
		"http://" + VLName + "." + Network + ":" + strconv.Itoa(VLHTTPPort),
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("the collector's config does not reach %s", want)
		}
	}
	for _, bare := range []string{"//" + VMName + ":", "//" + VLName + ":"} {
		if strings.Contains(conf, bare) {
			t.Errorf("the collector's config names a store by its short name (%s)", bare)
		}
	}
}
