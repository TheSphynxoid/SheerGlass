package units

import (
	"strings"
	"testing"
)

func TestAllHoldsListenInSocket(t *testing.T) {
	us, err := All("100.64.0.7:7700", "")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, u := range us {
		names = append(names, u.Name)
	}
	if !strings.HasPrefix(strings.Join(names, ","), "sheerglassd.socket,sheerglassd.service,sheerglass-agent.service,") {
		t.Fatalf("units = %v", names)
	}
	if !strings.Contains(us[0].Content, "ListenStream=100.64.0.7:7700\n") || !strings.Contains(us[0].Content, "FreeBind=yes") {
		t.Fatalf("socket = %s", us[0].Content)
	}
	if !strings.Contains(us[1].Content, "Requires=sheerglassd.socket") {
		t.Fatal("service does not require the socket")
	}
}

func TestSocketUnitIPv6AndBadListen(t *testing.T) {
	s, err := SocketUnit("[fd7a::1]:7700")
	if err != nil || !strings.Contains(s, "ListenStream=[fd7a::1]:7700\n") {
		t.Fatalf("ipv6: %v %s", err, s)
	}
	for _, bad := range []string{"", ":7700", "nohost", "1.2.3.4:7700\nExecStart=x", "box.tailnet.ts.net:7700"} {
		if _, err := SocketUnit(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A socket ordered after a normal service is a boot-time ordering cycle
// (sockets come before basic.target, which normal services follow).
func TestSocketIsNotOrderedAfterAService(t *testing.T) {
	s, err := SocketUnit("100.64.0.1:7700")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "After=") || strings.HasPrefix(line, "Requires=") || strings.HasPrefix(line, "Wants=") {
			t.Fatalf("socket unit has %q", line)
		}
	}
}

func TestListenStreamReadsBackTheSocketAddress(t *testing.T) {
	s, err := SocketUnit("[fd7a::1]:7700")
	if err != nil {
		t.Fatal(err)
	}
	if got := ListenStream(s); got != "[fd7a::1]:7700" {
		t.Fatalf("ListenStream = %q", got)
	}
	if got := ListenStream("[Unit]\n"); got != "" {
		t.Fatalf("no socket: %q", got)
	}
}

func TestAllUnits(t *testing.T) {
	us, err := All("100.64.0.7:7700", "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	byName := map[string]string{}
	for _, u := range us {
		names = append(names, u.Name)
		byName[u.Name] = u.Content
	}
	want := "sheerglassd.socket,sheerglassd.service,sheerglass-agent.service," +
		"sheerglass-update.service,sheerglass-update.path,sheerglass-update-check.service,sheerglass-update-check.timer,sheerglass-update-check.path"
	if strings.Join(names, ",") != want {
		t.Fatalf("units = %v", names)
	}
	if strings.Join(Names, ",") != strings.Replace(want, "sheerglassd.socket,", "sheerglassd.socket,sheerglassd-public.socket,", 1) {
		t.Fatalf("Names = %v", Names)
	}
	has := func(unit string, lines ...string) {
		t.Helper()
		for _, l := range lines {
			if !strings.Contains(byName[unit], "\n"+l+"\n") {
				t.Errorf("%s lacks %q", unit, l)
			}
		}
	}
	has(UpdatePath, "PathExists=/var/lib/sheerglassd/upgrade-request.json", "Unit=sheerglass-update.service", "WantedBy=multi-user.target")
	has(UpdateService, "Type=oneshot", "User=root", "ExecStart=/usr/local/bin/sheerglassd upgrade --request",
		"StateDirectory=sheerglass-update", "StateDirectoryMode=0755", "TimeoutStartSec=60min",
		"StartLimitIntervalSec=10min", "StartLimitBurst=10")
	has(CheckTimer, "OnBootSec=10min", "OnUnitActiveSec=6h", "RandomizedDelaySec=1h",
		"Unit=sheerglass-update-check.service", "WantedBy=timers.target")
	has(CheckService, "Type=oneshot", "ExecStart=/usr/local/bin/sheerglassd upgrade --check", "MemoryMax=384M")
	has(CheckPath, "PathChanged=/var/lib/sheerglassd/check-request.json", "Unit=sheerglass-update-check.service",
		"TriggerLimitIntervalSec=10min", "TriggerLimitBurst=30", "WantedBy=multi-user.target")
	// The check never removes its request: PathExists would start it for ever.
	if strings.Contains(byName[CheckPath], "PathExists=") {
		t.Error("the check's path unit uses PathExists=")
	}
	// PathChanged would miss a request written while the path unit was down.
	if strings.Contains(byName[UpdatePath], "PathChanged=") {
		t.Error("the path unit uses PathChanged=")
	}
	// Persistent= applies only to OnCalendar= timers.
	if strings.Contains(byName[CheckTimer], "\nPersistent=") {
		t.Error("the timer has Persistent=")
	}
	// The start limit belongs in [Unit], before [Service].
	svc := byName[UpdateService]
	if i := strings.Index(svc, "StartLimitBurst="); i < 0 || i > strings.Index(svc, "[Service]") {
		t.Error("StartLimitBurst is not in [Unit]")
	}
	has(CheckService, "Type=oneshot", "User=root", "ExecStart=/usr/local/bin/sheerglassd upgrade --check",
		"StateDirectory=sheerglass-update", "ProtectSystem=strict", "ReadWritePaths=/var/lib/sheerglass-update",
		"ProtectHome=yes", "PrivateTmp=yes", "NoNewPrivileges=yes")
	// The request service runs the whole upgrade: it writes /usr/local,
	// /etc/systemd/system and /root/sheerglass-backups.
	for _, l := range []string{"ProtectSystem=", "ProtectHome=", "ReadOnlyPaths=", "InaccessiblePaths="} {
		if strings.Contains(byName[UpdateService], "\n"+l) {
			t.Errorf("%s has %s, which would break the upgrade it runs", UpdateService, l)
		}
	}
	// The services are started by the path unit and the timer, never enabled.
	for _, s := range []string{UpdateService, CheckService} {
		if strings.Contains(byName[s], "[Install]") {
			t.Errorf("%s has an [Install] section", s)
		}
	}
	for n, c := range byName {
		if !strings.HasPrefix(c, "# ") {
			t.Errorf("%s has no header comment", n)
		}
	}
}

func TestPublicSocketUnit(t *testing.T) {
	s, err := PublicSocketUnit("172.30.0.1:7701")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ListenStream=172.30.0.1:7701\n", "FreeBind=yes\n", "NoDelay=yes\n", "FileDescriptorName=sheerglassd-public.socket\n",
		"Service=sheerglassd.service\n", "gateway", "WantedBy=sockets.target"} {
		if !strings.Contains(s, want) {
			t.Errorf("unit lacks %q:\n%s", want, s)
		}
	}
	if ListenStream(s) != "172.30.0.1:7701" {
		t.Errorf("ListenStream = %q", ListenStream(s))
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "After=") || strings.HasPrefix(line, "Requires=") || strings.HasPrefix(line, "Wants=") {
			t.Errorf("a socket unit must not order on services: %q", line)
		}
	}
	for _, bad := range []string{"", "172.30.0.1", "0.0.0.0:7701", ":7701", "[::]:7701", "[::]:80", "sheerglass.example.net:7701",
		"172.30.0.1:7701\nExecStart=/bin/sh", "172.30.0.1:7701\r\nListenStream=0.0.0.0:80", "172.30.0.1:7701 "} {
		if _, err := PublicSocketUnit(bad); err == nil {
			t.Errorf("PublicSocketUnit(%q) accepted", bad)
		}
	}
}

// An existing box's unit set does not change when public_listen is unset.
func TestAllOmitsThePublicSocketWhenUnset(t *testing.T) {
	us, err := All("100.64.0.7:7700", "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, u := range us {
		names = append(names, u.Name)
		if u.Name == PublicSocket {
			t.Fatal("public socket present")
		}
	}
	var wantNames []string
	for _, n := range Names {
		if n != PublicSocket {
			wantNames = append(wantNames, n)
		}
	}
	if strings.Join(names, ",") != strings.Join(wantNames, ",") {
		t.Errorf("units = %v, want %v", names, wantNames)
	}
	sock, _ := SocketUnit("100.64.0.7:7700")
	if us[0].Name != Socket || us[0].Content != sock {
		t.Error("the private socket unit changed")
	}
	with, err := All("100.64.0.7:7700", "172.30.0.1:7701")
	if err != nil {
		t.Fatal(err)
	}
	if len(with) != len(us)+1 || with[1].Name != PublicSocket || ListenStream(with[1].Content) != "172.30.0.1:7701" {
		t.Errorf("with public: %v", with)
	}
	for i := range us { // everything else is the same
		j := i
		if i >= 1 {
			j = i + 1
		}
		if with[j].Name != us[i].Name || with[j].Content != us[i].Content {
			t.Errorf("%s differs when public is set", us[i].Name)
		}
	}
	if _, err := All("100.64.0.7:7700", "0.0.0.0:7701"); err == nil {
		t.Error("a wildcard public listen was accepted")
	}
}

// The service wants the public socket (a missing unit is harmless to
// Wants=) but never requires it: a box without public entry starts alone.
func TestServerUnitWantsThePublicSocketOnly(t *testing.T) {
	us, _ := All("100.64.0.7:7700", "")
	var svc string
	for _, u := range us {
		if u.Name == Server {
			svc = u.Content
		}
	}
	if !strings.Contains(svc, "Wants=") || !strings.Contains(svc, PublicSocket) || strings.Contains(svc, "Requires="+PublicSocket) {
		t.Errorf("service:\n%s", svc)
	}
	for _, l := range strings.Split(svc, "\n") {
		if strings.HasPrefix(l, "Requires=") && strings.Contains(l, PublicSocket) {
			t.Errorf("service requires the public socket: %q", l)
		}
	}
}

func TestListenMessagesDoNotRequireTailscale(t *testing.T) {
	for _, f := range []func() error{
		func() error { _, err := SocketUnit("example.net:7700"); return err },
		func() error { _, err := PublicSocketUnit("example.net:7701"); return err },
	} {
		err := f()
		if err == nil || strings.Contains(err.Error(), "the Tailscale IP") {
			t.Errorf("err = %v", err)
		}
	}
	if _, err := SocketUnit("example.net:7700"); !strings.Contains(err.Error(), "a private address you choose, such as your Tailscale IP") {
		t.Errorf("err = %v", err)
	}
}

// A public address is no edge gateway: the unit is refused.
func TestPublicSocketUnitRefusesNonPrivateAddresses(t *testing.T) {
	for _, bad := range []string{"203.0.113.9:7701", "8.8.8.8:7701", "[fd00::1]:7701"} {
		if _, err := PublicSocketUnit(bad); err == nil {
			t.Errorf("PublicSocketUnit(%q) accepted", bad)
		}
	}
	if _, err := PublicSocketUnit("10.254.254.1:7701"); err != nil {
		t.Error(err)
	}
}

// Every service that SheerGlass installs, each of which holds or reads a key,
// writes no core dump: LimitCORE=0 in [Service]. The processes mark themselves
// not dumpable too (internal/nodump), which works where dumps are piped.
func TestUnitsForbidCoreDumps(t *testing.T) {
	us, err := All("100.64.0.7:7700", "10.200.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, u := range us {
		if !strings.HasSuffix(u.Name, ".service") {
			continue
		}
		n++
		_, service, ok := strings.Cut(u.Content, "\n[Service]\n")
		if service, _, _ = strings.Cut(service, "\n["); !ok || !strings.Contains("\n"+service+"\n", "\nLimitCORE=0\n") {
			t.Errorf("%s: no LimitCORE=0 in [Service]", u.Name)
		}
	}
	if n < 4 {
		t.Errorf("only %d services", n)
	}
}
