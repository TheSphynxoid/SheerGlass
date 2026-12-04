package spec

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const jobsBase = `
name: x
services:
  api:
    image: x:1
jobs:
  %s:
%s
`

func jobYAML(name, body string) string {
	return fmt.Sprintf(jobsBase, name, body)
}

const okJob = "    service: api\n    command: [\"/bin/prune\", \"--all\"]\n    schedule: \"0 4 * * *\"\n"

func TestJobsParseAndDefaults(t *testing.T) {
	a := mustParse(t, jobYAML("prune", okJob))
	if err := a.Validate(sizes); err != nil {
		t.Fatal(err)
	}
	j := a.Jobs["prune"]
	if j.Service != "api" || len(j.Command) != 2 || j.Schedule != "0 4 * * *" {
		t.Errorf("job = %+v", j)
	}
	if j.Timezone != "UTC" || j.Timeout.D() != time.Hour || j.Concurrency != ConcurrencyForbid || j.StartingDeadline.D() != DefaultStartingDeadline {
		t.Errorf("defaults = %+v", j)
	}
	loc, err := j.Location()
	if err != nil || loc.String() != "UTC" {
		t.Errorf("location = %v, %v", loc, err)
	}
	s, err := j.Cron()
	if err != nil {
		t.Fatal(err)
	}
	if n := s.Next(time.Date(2026, 1, 1, 5, 0, 0, 0, time.UTC)); !n.Equal(time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)) {
		t.Errorf("next = %v", n)
	}
}

func TestJobsCronUsesTimezone(t *testing.T) {
	a := mustParse(t, jobYAML("prune", okJob+"    timezone: Asia/Tokyo\n"))
	if err := a.Validate(sizes); err != nil {
		t.Fatal(err)
	}
	s, _ := a.Jobs["prune"].Cron()
	// 04:00 Tokyo is 19:00 UTC the day before.
	if n := s.Next(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); !n.Equal(time.Date(2026, 1, 1, 19, 0, 0, 0, time.UTC)) {
		t.Errorf("next = %v", n)
	}
}

func TestJobsExplicitFields(t *testing.T) {
	a := mustParse(t, jobYAML("prune", okJob+"    timeout: 90m\n    concurrency: replace\n    starting_deadline: 5m\n    secrets: [TOKEN]\n    env: {MODE: fast}\n"))
	if err := a.Validate(sizes); err != nil {
		t.Fatal(err)
	}
	j := a.Jobs["prune"]
	if j.Timeout.D() != 90*time.Minute || j.Concurrency != ConcurrencyReplace || j.StartingDeadline.D() != 5*time.Minute || j.Secrets[0] != "TOKEN" || j.Env["MODE"] != "fast" {
		t.Errorf("job = %+v", j)
	}
}

func TestJobsValidate(t *testing.T) {
	cases := []struct {
		name, job, body string
		want            []string
	}{
		{"unknown service", "prune", "    service: nope\n    command: [a]\n    schedule: \"* * * * *\"\n", []string{`job "prune"`, "service", "nope"}},
		{"empty command", "prune", "    service: api\n    command: []\n    schedule: \"* * * * *\"\n", []string{`job "prune"`, "command"}},
		{"empty argument", "prune", "    service: api\n    command: [a, \"\"]\n    schedule: \"* * * * *\"\n", []string{`job "prune"`, "command", "empty"}},
		{"NUL argument", "prune", "    service: api\n    command: [\"a\\0b\"]\n    schedule: \"* * * * *\"\n", []string{`job "prune"`, "command", "NUL"}},
		{"six-field cron", "prune", "    service: api\n    command: [a]\n    schedule: \"0 * * * * *\"\n", []string{`job "prune"`, "schedule"}},
		{"@every", "prune", "    service: api\n    command: [a]\n    schedule: \"@every 1m\"\n", []string{`job "prune"`, "schedule"}},
		{"CRON_TZ", "prune", "    service: api\n    command: [a]\n    schedule: \"CRON_TZ=Asia/Tokyo 0 4 * * *\"\n", []string{`job "prune"`, "schedule", "timezone"}},
		{"TZ", "prune", "    service: api\n    command: [a]\n    schedule: \"TZ=UTC 0 4 * * *\"\n", []string{`job "prune"`, "schedule"}},
		{"unknown timezone", "prune", okJob + "    timezone: Mars/Olympus\n", []string{`job "prune"`, "timezone", "Mars/Olympus"}},
		{"timeout zero", "prune", okJob + "    timeout: 0s\n", []string{`job "prune"`, "timeout"}},
		{"timeout over 24h", "prune", okJob + "    timeout: 25h\n", []string{`job "prune"`, "timeout"}},
		{"concurrency", "prune", okJob + "    concurrency: maybe\n", []string{`job "prune"`, "concurrency", "maybe"}},
		{"deadline zero", "prune", okJob + "    starting_deadline: 0s\n", []string{`job "prune"`, "starting_deadline"}},
		{"deadline over 24h", "prune", okJob + "    starting_deadline: 48h\n", []string{`job "prune"`, "starting_deadline"}},
		{"secret name", "prune", okJob + "    secrets: [lower]\n", []string{`job "prune"`, "secret", "lower"}},
		{"env name", "prune", okJob + "    env: {\"1BAD\": v}\n", []string{`job "prune"`, "env", "1BAD"}},
		{"env name with equals", "prune", okJob + "    env: {\"A=B\": v}\n", []string{`job "prune"`, "env"}},
		{"job name", "Bad_Name", okJob, []string{`job name "Bad_Name"`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantErr(t, jobYAML(c.job, c.body), c.want...)
		})
	}
}

func TestJobsEnvIsLiteral(t *testing.T) {
	const svcSecret = `
name: x
services:
  api:
    image: x:1
    secrets: [DB_URL]
jobs:
  prune:
    service: api
    command: [a]
    schedule: "0 4 * * *"
    env: {DB_URL: plain}
`
	cases := []struct {
		name, yaml string
		want       []string
	}{
		{"interpolation", jobYAML("prune", okJob+"    env: {TOKEN: \"pre-${HIDDEN_VALUE}\"}\n"),
			[]string{`job "prune"`, "TOKEN", "does not interpolate", "secrets:"}},
		{"job secret", jobYAML("prune", okJob+"    secrets: [TOKEN]\n    env: {TOKEN: plain}\n"),
			[]string{`job "prune"`, "TOKEN", "secrets"}},
		{"service secret", svcSecret, []string{`job "prune"`, "DB_URL", `service "api"`, "secrets"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantErr(t, c.yaml, c.want...)
			a := mustParse(t, c.yaml)
			if err := a.Validate(sizes); err != nil && (strings.Contains(err.Error(), "HIDDEN_VALUE") || strings.Contains(err.Error(), "plain")) {
				t.Errorf("error shows the env value: %v", err)
			}
		})
	}
	// A dollar sign alone is a literal value.
	a := mustParse(t, jobYAML("prune", okJob+"    env: {PRICE: \"$5\"}\n"))
	if err := a.Validate(sizes); err != nil {
		t.Fatal(err)
	}
}

func TestJobsExplicitZeroDurationIsAParseError(t *testing.T) {
	for _, f := range []string{"timeout", "starting_deadline"} {
		for _, v := range []string{"0s", "-5m"} {
			_, err := Parse([]byte(jobYAML("prune", okJob+"    "+f+": "+v+"\n")))
			if err == nil || !strings.Contains(err.Error(), `job "prune"`) || !strings.Contains(err.Error(), f) {
				t.Errorf("%s: %s: err = %v", f, v, err)
			}
		}
	}
	a := mustParse(t, jobYAML("prune", okJob))
	if a.Jobs["prune"].Timeout.D() != time.Hour {
		t.Error("omitted timeout lost its default")
	}
}

func TestJobsRefuseLocalTimezone(t *testing.T) {
	wantErr(t, jobYAML("prune", okJob+"    timezone: Local\n"), `job "prune"`, "timezone")
}
