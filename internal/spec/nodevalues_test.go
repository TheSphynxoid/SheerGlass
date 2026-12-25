package spec

import (
	"strings"
	"testing"
)

// A value a node refuses for its whole assignment is refused by Validate
// first, naming where it is: a volume's owner the node can't read, an env
// name it can't set, a value holding a NUL byte, a mount at a relative
// path, an env entry longer than a process's environment takes.
func TestValidateRefusesWhatANodeRefuses(t *testing.T) {
	const head = "name: shop\nservices:\n  web:\n    image: nginx\n"
	vol := func(owner string) string {
		return head + "    mounts: {/data: files}\nresources:\n  files:\n    volume: {owner: " + owner + "}\n"
	}
	long := strings.Repeat("x", MaxEnvEntry)
	for name, c := range map[string]struct{ y, want string }{
		"owner a word":           {vol(`"x"`), `resource "files": volume owner "x"`},
		"owner a name":           {vol(`postgres`), `volume owner "postgres"`},
		"owner three parts":      {vol(`"1:2:3"`), `volume owner "1:2:3"`},
		"owner with a sign":      {vol(`"+5"`), `volume owner "+5"`},
		"owner negative":         {vol(`"-1"`), `volume owner "-1"`},
		"owner past uid range":   {vol(`"4294967295"`), `volume owner "4294967295"`},
		"owner empty gid":        {vol(`"1000:"`), `volume owner "1000:"`},
		"env name empty":         {head + "    env: {\"\": x}\n", `service "web": env name "" is empty`},
		"env name with =":        {head + "    env: {\"A=B\": x}\n", `service "web": env name "A=B" holds =`},
		"env value with NUL":     {head + "    env: {A: \"x\\0y\"}\n", `services.web.env.A holds a NUL byte`},
		"env name with NUL":      {head + "    env: {\"A\\0\": x}\n", `services.web.env holds a NUL byte`},
		"image with NUL":         {"name: shop\nservices:\n  web:\n    image: \"nginx\\0\"\n", `services.web.image holds a NUL byte`},
		"health cmd with NUL":    {head + "    health: {cmd: [\"true\\0\"]}\n", `services.web.health.cmd holds a NUL byte`},
		"job env with NUL":       {head + "jobs:\n  tick:\n    service: web\n    command: [date]\n    schedule: \"0 4 * * *\"\n    env: {A: \"\\0\"}\n", `jobs.tick.env.A holds a NUL byte`},
		"mount relative":         {head + "    mounts: {data: files}\nresources:\n  files:\n    volume: {}\n", `service "web": mount path "data" is not absolute`},
		"env entry too long":     {head + "    env: {A: \"" + long + "\"}\n", `service "web": env A is longer than`},
		"job env entry too long": {head + "jobs:\n  tick:\n    service: web\n    command: [date]\n    schedule: \"0 4 * * *\"\n    env: {A: \"" + long + "\"}\n", `job "tick": env A is longer than`},
	} {
		t.Run(name, func(t *testing.T) { wantErr(t, c.y, c.want) })
	}
}

// What a node takes is taken: an owner as uid or uid:gid, an env name of
// any other form (the node sets it), a mount at an absolute path, a long
// value that still fits.
func TestValidateTakesWhatANodeTakes(t *testing.T) {
	ok := []string{
		"name: shop\nservices:\n  web:\n    image: nginx\n    mounts: {/data: files}\nresources:\n  files:\n    volume: {owner: \"10001:10001\"}\n",
		"name: shop\nservices:\n  web:\n    image: nginx\n    mounts: {/data: files}\nresources:\n  files:\n    volume: {owner: 1000}\n",
		"name: shop\nservices:\n  web:\n    image: nginx\n    mounts: {/data: files}\nresources:\n  files:\n    volume: {owner: \"0:4294967294\"}\n",
		"name: shop\nservices:\n  web:\n    image: nginx\n    env: {my-var: x, dotted.name: y}\n",
		"name: shop\nservices:\n  web:\n    image: nginx\n    env: {A: \"" + strings.Repeat("x", MaxEnvEntry-len("A=")-1) + "\"}\n",
	}
	for i, y := range ok {
		a := mustParse(t, y)
		if err := a.Validate(sizes); err != nil {
			t.Errorf("spec %d: %v", i, err)
		}
	}
}

// Every owner the rule takes is one the node reads, and the other way
// round among the forms people write.
func TestParseOwner(t *testing.T) {
	for s, want := range map[string][2]uint32{"0": {0, 0}, "1000": {1000, 1000}, "10001:10002": {10001, 10002}, "007:8": {7, 8}} {
		uid, gid, err := ParseOwner(s)
		if err != nil || [2]uint32{uid, gid} != want {
			t.Errorf("ParseOwner(%q) = %d, %d, %v", s, uid, gid, err)
		}
	}
	for _, s := range []string{"", ":", "x", "1000:", ":1000", "1:2:3", " 1", "1 ", "+1", "-1", "0x10", "4294967295", "1:4294967295", "99999999999"} {
		if _, _, err := ParseOwner(s); err == nil {
			t.Errorf("ParseOwner(%q) took it", s)
		}
	}
}
