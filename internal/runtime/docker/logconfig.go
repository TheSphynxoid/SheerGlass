package docker

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// logOpts are the log drivers a node passes to the engine, each with the
// options it may have: those SheerGlass sets itself (resolve.CappedLog,
// telemetry.LogConfig, a run's json-file). A driver or an option the control
// plane sends besides is refused: some have the root daemon connect to an
// address or read a file of the host (syslog-address, splunk-capath, ...).
var logOpts = map[string][]string{
	"json-file": {"max-size", "max-file", "compress"},
	"local":     {"max-size", "max-file", "compress"},
	"fluentd":   {"fluentd-address", "fluentd-async", "tag", "labels"},
}

// checkLog refuses c's log config unless its driver and every option are in
// logOpts, and a fluentd address is a TCP port on the node's loopback (where
// sg-otel listens). It names the driver and the options, never a value.
func checkLog(c model.Container) error {
	l := c.Log
	if l == nil {
		return nil
	}
	allowed, ok := logOpts[l.Driver]
	if !ok {
		return &containerErr{c.Name, fmt.Errorf("log driver %q: a node uses only %s", l.Driver, strings.Join(logDrivers(), ", "))}
	}
	for k, v := range l.Opts {
		if !slices.Contains(allowed, k) {
			return &containerErr{c.Name, fmt.Errorf("log driver %s: option %q is not one a node passes on (%s)", l.Driver, k, strings.Join(allowed, ", "))}
		}
		if k == "fluentd-address" && !loopbackTCP(v) {
			return &containerErr{c.Name, fmt.Errorf("log driver fluentd: its address must be a TCP port on the node's loopback, where sg-otel listens")}
		}
	}
	return nil
}

func logDrivers() []string {
	ds := make([]string, 0, len(logOpts))
	for d := range logOpts {
		ds = append(ds, d)
	}
	sort.Strings(ds)
	return ds
}

// loopbackTCP reports whether a is host:port, or tcp://host:port, with a
// loopback IP for host.
func loopbackTCP(a string) bool {
	a = strings.TrimPrefix(a, "tcp://")
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		return false
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
