package telemetry

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// Platform object names and paths.
const (
	OtelName = "sg-otel"
	VMName   = "sg-victoriametrics"
	VLName   = "sg-victorialogs"
	// Network joins sg-otel to the stores.
	Network = "sg-telemetry"
	// ConfigPath is where sg-otel reads CollectorConfig. The collector does
	// not watch its config, so the file is hashed: a change recreates it.
	ConfigPath = "/etc/sheerglass/otel.yaml"
	// DockerSocket is bound read-only into sg-otel for docker_stats.
	DockerSocket = "/var/run/docker.sock"
	// Store HTTP ports inside their containers.
	VMHTTPPort = 8428
	VLHTTPPort = 9428
)

// Platform returns the telemetry node's containers (sg-victoriametrics,
// sg-victorialogs, sg-otel), the sg-telemetry network and the stores' data
// volumes (under <DataRoot>/volumes/<org>/_platform/). sg-otel joins appNets,
// the app networks on node, as "sg-otel", and receives each app's OTLP on
// its own network only (CollectorConfig). The stores publish their HTTP
// ports on 127.0.0.1 only (cfg.VMPort, cfg.VLPort), sg-otel its fluentd
// port likewise. Retention comes from cfg; images from cfg.Images. None of
// them uses the fluentd log driver: sg-otel would log to itself.
//
// agentStats says that the node's agent measures the containers and sends
// the figures to VictoriaMetrics (it announced stats=1): sg-otel then gets no
// Docker socket, unless cfg.CollectorSocket, the operator's choice, keeps it.
func Platform(cfg config.TelemetryConf, org, deployment, node string, appNets []AppNet, agentStats bool) ([]model.Container, []model.NetworkSpec, []model.VolumeSpec, error) {
	for _, k := range config.TelemetryImageKeys {
		if cfg.Images[k] == "" {
			return nil, nil, nil, fmt.Errorf("telemetry: no image for %s (telemetry.images.%s)", k, k)
		}
	}
	appNets = slices.Clone(appNets)
	slices.SortFunc(appNets, func(a, b AppNet) int { return strings.Compare(a.Name, b.Name) })
	appNets = slices.CompactFunc(appNets, func(a, b AppNet) bool { return a == b })
	socket := SocketForCollector(cfg, agentStats)
	vmURL, vlURL := storeURLs(!socket)
	otelConf, err := CollectorConfig(node, vmURL, vlURL, appNets, socket)
	if err != nil {
		return nil, nil, nil, err
	}
	labels := func(kindKey, kindVal string) map[string]string {
		return map[string]string{
			resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: resolve.PlatformApp,
			resolve.LabelDeployment: deployment, kindKey: kindVal,
		}
	}
	loopback := func(host, port int) []model.PortBinding {
		return []model.PortBinding{{HostIP: "127.0.0.1", HostPort: host, ContainerPort: port}}
	}
	store := func(name, service, image, dataDir, retention string, hostPort, port int) model.Container {
		return model.Container{
			Name:  name,
			Image: image,
			Cmd: []string{"-storageDataPath=" + dataDir, "-retentionPeriod=" + retention,
				"-httpListenAddr=:" + strconv.Itoa(port)},
			Env:      map[string]string{},
			Mounts:   []model.Mount{{Volume: name, ContainerPath: dataDir}},
			Networks: []string{Network},
			Labels:   labels(resolve.LabelService, service),
			Ports:    loopback(hostPort, port),
		}
	}
	var nets []string
	for _, n := range appNets {
		nets = append(nets, n.Name)
	}
	cs := []model.Container{
		store(VMName, "victoriametrics", cfg.Images["victoriametrics"], "/storage", cfg.MetricsRetention, cfg.VMPort, VMHTTPPort),
		store(VLName, "victorialogs", cfg.Images["victorialogs"], "/vlogs", cfg.LogsRetention, cfg.VLPort, VLHTTPPort),
		{
			Name:      OtelName,
			Image:     cfg.Images["otel"],
			Cmd:       []string{"--config=" + ConfigPath},
			Env:       map[string]string{},
			Mounts:    otelMounts(socket),
			Networks:  append([]string{Network}, nets...),
			Aliases:   []string{OtelName},
			Labels:    labels(resolve.LabelService, "otel"),
			Ports:     loopback(FluentPort, FluentPort),
			Files:     []model.File{{Path: ConfigPath, Content: otelConf, Mode: 0o644}},
			DependsOn: []string{VMName, VLName},
		},
	}
	for i := range cs {
		if err := resolve.SetConfigHash(&cs[i]); err != nil {
			return nil, nil, nil, fmt.Errorf("telemetry: %w", err)
		}
	}
	// The stores' images run as root: their directories need no owner.
	vols := []model.VolumeSpec{
		{Name: VMName, Path: org + "/" + resolve.PlatformApp + "/victoriametrics"},
		{Name: VLName, Path: org + "/" + resolve.PlatformApp + "/victorialogs"},
	}
	tel := model.NetworkSpec{Name: Network, Labels: labels(resolve.LabelNetwork, "telemetry")}
	return cs, []model.NetworkSpec{tel}, vols, nil
}

// storeURLs are the stores' addresses in sg-otel's config. sg-otel joins
// every app network on the node, and Docker's DNS answers a short name from
// the network whose name sorts first, so the stores are named with their
// network (<name>.sg-telemetry), which only a container on sg-telemetry
// answers to: an app's alias has no dot, nor a name beginning with sg-
// (spec.IsPlatformName). Where sg-otel keeps what it had before v0.20.0
// (the Docker socket: an older agent, or the operator's choice), qualified
// is false and so are the names, so that nothing is recreated.
func storeURLs(qualified bool) (vm, vl string) {
	vmHost, vlHost := VMName, VLName
	if qualified {
		vmHost, vlHost = VMName+"."+Network, VLName+"."+Network
	}
	return "http://" + vmHost + ":" + strconv.Itoa(VMHTTPPort), "http://" + vlHost + ":" + strconv.Itoa(VLHTTPPort)
}

// SocketForCollector reports whether sg-otel gets the Docker socket: for an
// agent that doesn't measure the containers itself, or by the operator's
// choice.
func SocketForCollector(cfg config.TelemetryConf, agentStats bool) bool {
	return !agentStats || cfg.CollectorSocket
}

// otelMounts is sg-otel's mounts: the Docker socket, read-only, or none.
func otelMounts(socket bool) []model.Mount {
	if !socket {
		return nil
	}
	return []model.Mount{{HostPath: DockerSocket, ContainerPath: DockerSocket, ReadOnly: true}}
}
