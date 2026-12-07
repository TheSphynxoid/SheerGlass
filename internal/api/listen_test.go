package api

import "testing"

func TestActivatedOnlyForThisProcess(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	cases := []struct {
		name string
		m    map[string]string
		want bool
	}{
		{"none", map[string]string{}, false},
		{"this pid", map[string]string{"LISTEN_PID": "42", "LISTEN_FDS": "1"}, true},
		{"other pid", map[string]string{"LISTEN_PID": "41", "LISTEN_FDS": "1"}, false},
		{"zero fds", map[string]string{"LISTEN_PID": "42", "LISTEN_FDS": "0"}, false},
		{"bad fds", map[string]string{"LISTEN_PID": "42", "LISTEN_FDS": "x"}, false},
	}
	for _, c := range cases {
		if got := activated(env(c.m), 42); got != c.want {
			t.Errorf("%s: activated = %v", c.name, got)
		}
	}
}

func TestSameAddr(t *testing.T) {
	if err := sameAddr("n", "listen", "100.64.0.7:7700", "100.64.0.7:7700"); err != nil {
		t.Fatal(err)
	}
	if err := sameAddr("n", "listen", "[fd7a::1]:7700", "[fd7a:0::1]:7700"); err != nil {
		t.Fatal(err)
	}
	if err := sameAddr("n", "listen", "100.64.0.7:7701", "100.64.0.7:7700"); err == nil {
		t.Fatal("other port accepted")
	}
	if err := sameAddr("n", "listen", "100.64.0.8:7700", "100.64.0.7:7700"); err == nil {
		t.Fatal("other host accepted")
	}
}

func TestServeWithoutActivationBinds(t *testing.T) {
	t.Setenv("LISTEN_PID", "")
	l, err := listener(PrivateSocketName, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}
