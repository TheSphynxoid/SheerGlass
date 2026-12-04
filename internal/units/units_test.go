package units

import (
	"strings"
	"testing"
)

func TestAllHoldsListenInSocket(t *testing.T) {
	us, err := All("100.64.0.7:7700")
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
	us, err := All("100.64.0.7:7700")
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
		"sheerglass-update.service,sheerglass-update.path,sheerglass-update-check.service,sheerglass-update-check.timer"
	if strings.Join(names, ",") != want {
		t.Fatalf("units = %v", names)
	}
	if strings.Join(Names, ",") != want {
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
	has(CheckTimer, "OnBootSec=10min", "OnUnitActiveSec=1d", "RandomizedDelaySec=1h",
		"Unit=sheerglass-update-check.service", "WantedBy=timers.target")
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
