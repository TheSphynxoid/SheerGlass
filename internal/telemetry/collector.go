// Package telemetry is SheerGlass's observability: an OpenTelemetry
// Collector (sg-otel) and the VictoriaMetrics and VictoriaLogs stores
// (sg-victoriametrics, sg-victorialogs) on the telemetry node, the env and
// log driver that connect managed containers to them, and the queries the
// control plane serves from the stores.
//
// Only SheerGlass's containers are observed. Logs arrive through the
// fluentd log driver the runtime sets on managed containers (Docker's json
// log files are never read); docker_stats sees every container, so its
// metrics are filtered to those labelled sheerglass.managed=true.
package telemetry

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// Collector ports inside sg-otel.
const (
	OTLPGRPCPort = 4317
	OTLPHTTPPort = 4318
	FluentPort   = 24224
)

// DockerAPIVersion is the Docker API version docker_stats speaks (Docker
// Engine 25 and later; Engine 29 refuses older versions).
const DockerAPIVersion = "1.44"

// resourceLabels are the container labels docker_stats copies onto
// metrics (as resource attributes) and the log driver sends with each
// line; managed is only needed by the metrics filter.
var resourceLabels = []string{resolve.LabelOrg, resolve.LabelApp, resolve.LabelService, resolve.LabelDeployment}

// CollectorConfig is sg-otel's configuration (OpenTelemetry Collector
// contrib) for node: docker_stats metrics of managed containers, logs from
// the fluentd log driver (fluentforward on FluentPort), and OTLP from apps
// (gRPC OTLPGRPCPort, HTTP OTLPHTTPPort, on every network sg-otel joins).
// Everything is tagged host.name=node; container metrics and logs carry
// the sheerglass.* labels as resource attributes (apps set theirs through
// OTEL_RESOURCE_ATTRIBUTES). Metrics go to VictoriaMetrics at vmURL by
// remote write, logs to VictoriaLogs at vlURL over OTLP/HTTP; OTLP traces
// are dropped (no trace store yet).
func CollectorConfig(node string, vmURL, vlURL string) ([]byte, error) {
	if node == "" {
		return nil, errors.New("telemetry: collector: no node name")
	}
	for _, u := range []string{vmURL, vlURL} {
		p, err := url.Parse(u)
		if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
			return nil, fmt.Errorf("telemetry: collector: store URL %q must be an http URL", u)
		}
	}
	metricLabels := map[string]string{resolve.LabelManaged: resolve.LabelManaged, resolve.LabelResource: resolve.LabelResource}
	for _, l := range resourceLabels {
		metricLabels[l] = l
	}
	endpoint := func(port int) map[string]any { return map[string]any{"endpoint": "0.0.0.0:" + strconv.Itoa(port)} }
	node1 := []string{"resource/node", "batch"}
	cfg := map[string]any{
		"receivers": map[string]any{
			"docker_stats": map[string]any{
				"endpoint":                          "unix://" + DockerSocket,
				"api_version":                       DockerAPIVersion,
				"collection_interval":               "30s",
				"container_labels_to_metric_labels": metricLabels,
				"metrics": map[string]any{
					"container.restarts": map[string]any{"enabled": true},
				},
			},
			"fluentforward": endpoint(FluentPort),
			"otlp": map[string]any{"protocols": map[string]any{
				"grpc": endpoint(OTLPGRPCPort),
				"http": endpoint(OTLPHTTPPort),
			}},
		},
		"processors": map[string]any{
			// docker_stats reports every container on the machine.
			"filter/managed": map[string]any{
				"error_mode": "ignore",
				"metrics": map[string]any{"metric": []string{
					`resource.attributes["` + resolve.LabelManaged + `"] != "true"`,
				}},
			},
			// Only managed containers log through the fluentd driver;
			// anything else sent to the port lacks the app label.
			"filter/managed_logs": map[string]any{
				"error_mode": "ignore",
				"logs": map[string]any{"log_record": []string{
					`resource.attributes["` + resolve.LabelApp + `"] == nil`,
				}},
			},
			// The log driver sends labels as record fields: make them
			// resource attributes, like docker_stats' and the apps'.
			"groupbyattrs/labels": map[string]any{"keys": resourceLabels},
			"resource/node": map[string]any{"attributes": []map[string]any{
				{"key": "host.name", "value": node, "action": "upsert"},
			}},
			"batch": map[string]any{},
		},
		"exporters": map[string]any{
			"prometheusremotewrite": map[string]any{
				"endpoint":                         strings.TrimRight(vmURL, "/") + "/api/v1/write",
				"add_metric_suffixes":              false,
				"resource_to_telemetry_conversion": map[string]any{"enabled": true},
			},
			"otlphttp/victorialogs": map[string]any{
				"logs_endpoint": strings.TrimRight(vlURL, "/") + "/insert/opentelemetry/v1/logs",
			},
			// There is no trace store yet: apps' traces are accepted and
			// dropped rather than refused.
			"nop": map[string]any{},
		},
		"service": map[string]any{
			"pipelines": map[string]any{
				"metrics/containers": pipeline([]string{"docker_stats"}, append([]string{"filter/managed"}, node1...), "prometheusremotewrite"),
				"metrics/apps":       pipeline([]string{"otlp"}, node1, "prometheusremotewrite"),
				"logs/containers": pipeline([]string{"fluentforward"},
					append([]string{"groupbyattrs/labels", "filter/managed_logs"}, node1...), "otlphttp/victorialogs"),
				"logs/apps":   pipeline([]string{"otlp"}, node1, "otlphttp/victorialogs"),
				"traces/apps": pipeline([]string{"otlp"}, nil, "nop"),
			},
		},
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return nil, fmt.Errorf("telemetry: collector: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("telemetry: collector: %w", err)
	}
	return buf.Bytes(), nil
}

func pipeline(receivers, processors []string, exporter string) map[string]any {
	return map[string]any{"receivers": receivers, "processors": processors, "exporters": []string{exporter}}
}
