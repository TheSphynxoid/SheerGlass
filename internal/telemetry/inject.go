package telemetry

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// FluentAddress is where the Docker daemon sends managed containers' logs:
// sg-otel's fluentforward port, published on the host's loopback only.
var FluentAddress = "127.0.0.1:" + strconv.Itoa(FluentPort)

// PlatformEnv is the env injected into every service on the telemetry
// node: the OTLP endpoint (sg-otel on the app's network), the resource
// attributes tagging what the app sends, and its service name. Its source
// in the env view is "platform"; the file and the dashboard override it.
// The deployment is left out: env is hashed, and naming it would recreate
// every unchanged service on each deploy (container logs and metrics get
// it from the container's label).
func PlatformEnv(org, app, service string) map[string]string {
	return map[string]string{
		"OTEL_EXPORTER_OTLP_ENDPOINT": "http://" + OtelName + ":" + strconv.Itoa(OTLPHTTPPort),
		"OTEL_RESOURCE_ATTRIBUTES": strings.Join([]string{
			resolve.LabelOrg + "=" + org,
			resolve.LabelApp + "=" + app,
			resolve.LabelService + "=" + service,
		}, ","),
		"OTEL_SERVICE_NAME": app + "-" + service,
	}
}

// LogConfig is the log driver of managed containers on the telemetry node:
// fluentd to sg-otel, asynchronous so a container starts and runs while
// sg-otel is down (Docker's dual logging keeps `docker logs` working), each
// line tagged with the container name and its sheerglass.* labels.
func LogConfig() *model.LogConfig {
	return &model.LogConfig{Driver: "fluentd", Opts: map[string]string{
		"fluentd-address": FluentAddress,
		"fluentd-async":   "true",
		"tag":             "{{.Name}}",
		"labels":          strings.Join(resourceLabels, ","),
	}}
}

// ShipLogs sends c's logs to sg-otel (LogConfig) and updates its config
// hash. The telemetry containers themselves keep the default driver.
func ShipLogs(c *model.Container) error {
	c.Log = LogConfig()
	if err := resolve.SetConfigHash(c); err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	return nil
}
