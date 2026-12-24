package docker

import (
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// A container's log driver and its options are only those SheerGlass uses
// itself: json-file and local with their size caps, and fluentd to a
// collector on the node's own loopback. Nothing else an assignment names
// reaches the engine: no other driver, no address of a socket or a file.
func TestLogDriverOnlyAsSheerGlassUsesIt(t *testing.T) {
	ok := []*model.LogConfig{
		nil,
		resolve.CappedLog(),
		telemetry.LogConfig(),
		{Driver: "json-file", Opts: map[string]string{"max-size": "20m", "max-file": "2"}},
		{Driver: "fluentd", Opts: map[string]string{"fluentd-address": "tcp://127.0.0.1:24224"}},
	}
	for _, l := range ok {
		if err := checkLog(model.Container{Name: "sg-aa-shop-web", Log: l}); err != nil {
			t.Errorf("%+v: %v", l, err)
		}
	}
	refused := []*model.LogConfig{
		{Driver: "syslog", Opts: map[string]string{"syslog-address": "unix:///run/docker.sock"}},
		{Driver: "splunk", Opts: map[string]string{"splunk-capath": "/etc/shadow"}},
		{Driver: "gelf"},
		{Driver: "", Opts: map[string]string{"max-size": "1m"}},
		{Driver: "fluentd", Opts: map[string]string{"fluentd-address": "unix:///run/docker.sock"}},
		{Driver: "fluentd", Opts: map[string]string{"fluentd-address": "10.0.0.5:24224"}},
		{Driver: "fluentd", Opts: map[string]string{"fluentd-address": "tcp://collector.example.net:24224"}},
		{Driver: "json-file", Opts: map[string]string{"max-size": "10m", "syslog-address": "unix:///x"}},
		{Driver: "local", Opts: map[string]string{"path": "/etc"}},
	}
	for _, l := range refused {
		err := checkLog(model.Container{Name: "sg-aa-shop-web", Log: l})
		if err == nil {
			t.Errorf("%+v was let through", l)
			continue
		}
		if strings.Contains(err.Error(), "/run/docker.sock") || strings.Contains(err.Error(), "/etc") {
			t.Errorf("the refusal carries an option's value: %v", err)
		}
	}
}
