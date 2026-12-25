package spec

import (
	"fmt"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
	"gopkg.in/yaml.v3"
)

const (
	ConcurrencyForbid  = "forbid"
	ConcurrencyReplace = "replace"
	ConcurrencyAllow   = "allow"

	DefaultJobTimeout       = time.Hour
	MaxRunTimeout           = 24 * time.Hour
	DefaultStartingDeadline = time.Hour
	MaxStartingDeadline     = 24 * time.Hour
)

// cronParser reads the standard five-field form only: no seconds, no
// descriptors such as @every.
var cronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)

// Duration is a time.Duration written in the spec as "90m" or "1h30m".
type Duration time.Duration

// D returns d as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) String() string { return time.Duration(d).String() }

func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// UnmarshalYAML reads a duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("line %d: %q is not a duration like 90m or 1h30m", n.Line, s)
	}
	*d = Duration(v)
	return nil
}

// Job is a command run on a schedule in the container setup of a service.
type Job struct {
	Service          string            `yaml:"service"`
	Command          []string          `yaml:"command"`
	Schedule         string            `yaml:"schedule"`
	Timezone         string            `yaml:"timezone"`
	Timeout          Duration          `yaml:"timeout"`
	Concurrency      string            `yaml:"concurrency"`
	StartingDeadline Duration          `yaml:"starting_deadline"`
	Secrets          []string          `yaml:"secrets"`
	Env              map[string]string `yaml:"env"`
}

// checkJobDurations refuses an explicit zero or negative timeout or
// starting_deadline, so no parsed spec carries one (an omitted field gets
// its default, and 0 would be indistinguishable from omitted afterwards).
func checkJobDurations(b []byte) error {
	var raw struct {
		Jobs map[string]map[string]yaml.Node `yaml:"jobs"`
	}
	if yaml.Unmarshal(b, &raw) != nil {
		return nil // the strict decode reports it
	}
	for _, name := range sortedKeys(raw.Jobs) {
		for _, f := range []string{"timeout", "starting_deadline"} {
			n, ok := raw.Jobs[name][f]
			if !ok {
				continue
			}
			var d Duration
			if n.Decode(&d) == nil && d <= 0 {
				return fmt.Errorf("spec: job %q: %s must be more than 0 (leave it out for the default)", name, f)
			}
		}
	}
	return nil
}

func (j *Job) applyDefaults() {
	if j.Timezone == "" {
		j.Timezone = "UTC"
	}
	if j.Timeout == 0 {
		j.Timeout = Duration(DefaultJobTimeout)
	}
	if j.Concurrency == "" {
		j.Concurrency = ConcurrencyForbid
	}
	if j.StartingDeadline == 0 {
		j.StartingDeadline = Duration(DefaultStartingDeadline)
	}
}

// Location is the job's timezone.
func (j Job) Location() (*time.Location, error) {
	if j.Timezone == "" || j.Timezone == "Local" {
		return nil, fmt.Errorf("timezone %q must name a zone", j.Timezone)
	}
	return time.LoadLocation(j.Timezone)
}

// Cron parses the schedule, evaluated in the job's location.
func (j Job) Cron() (cron.Schedule, error) {
	if err := checkSchedule(j.Schedule); err != nil {
		return nil, err
	}
	loc, err := j.Location()
	if err != nil {
		return nil, err
	}
	s, err := cronParser.Parse(j.Schedule)
	if err != nil {
		return nil, err
	}
	if ss, ok := s.(*cron.SpecSchedule); ok {
		ss.Location = loc
	}
	return s, nil
}

func checkSchedule(s string) error {
	t := strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(t, "CRON_TZ=") || strings.HasPrefix(t, "TZ="):
		return fmt.Errorf("schedule %q must not name a timezone; set the job's timezone field", s)
	case strings.HasPrefix(t, "@"):
		return fmt.Errorf("schedule %q must be five fields like %q, not a descriptor", s, "0 4 * * *")
	}
	return nil
}

// validateJob appends the problems of one job to add; serviceSecrets are
// each service's secrets as a set.
func (a *App) validateJob(name string, j Job, serviceSecrets map[string]map[string]bool, add func(string, ...any)) {
	if !nameRe.MatchString(name) {
		add("job name %q must match %s", name, nameRe)
	}
	if _, ok := a.Services[j.Service]; !ok {
		add("job %q: service %q is not a service of this app", name, j.Service)
	}
	if len(j.Command) == 0 {
		add("job %q: command is required", name)
	}
	for i, arg := range j.Command {
		if arg == "" {
			add("job %q: command argument %d is empty", name, i+1)
		}
		if strings.ContainsRune(arg, 0) {
			add("job %q: command argument %d contains a NUL byte", name, i+1)
		}
	}
	if err := checkSchedule(j.Schedule); err != nil {
		add("job %q: %v", name, err)
	} else if sched, err := cronParser.Parse(j.Schedule); err != nil {
		add("job %q: schedule %q is not a five-field cron expression like %q: %v", name, j.Schedule, "0 4 * * *", err)
	} else if err := FiresYearly(sched); err != nil {
		add("job %q: schedule %q %v", name, j.Schedule, err)
	}
	if j.Timezone == "" || j.Timezone == "Local" {
		add("job %q: timezone %q must name a zone like UTC or Europe/Paris, not the server's own", name, j.Timezone)
	} else if _, err := j.Location(); err != nil {
		add("job %q: timezone %q is not a known timezone like UTC or Europe/Paris", name, j.Timezone)
	}
	if j.Timeout.D() <= 0 || j.Timeout.D() > MaxRunTimeout {
		add("job %q: timeout must be more than 0 and at most %s", name, MaxRunTimeout)
	}
	switch j.Concurrency {
	case ConcurrencyForbid, ConcurrencyReplace, ConcurrencyAllow:
	default:
		add("job %q: concurrency %q must be %s, %s or %s", name, j.Concurrency, ConcurrencyForbid, ConcurrencyReplace, ConcurrencyAllow)
	}
	if j.StartingDeadline.D() <= 0 || j.StartingDeadline.D() > MaxStartingDeadline {
		add("job %q: starting_deadline must be more than 0 and at most %s", name, MaxStartingDeadline)
	}
	for _, sec := range j.Secrets {
		if !secretNameRe.MatchString(sec) {
			add("job %q: secret name %q must match %s", name, sec, secretNameRe)
		}
	}
	own := make(map[string]bool, len(j.Secrets))
	for _, sec := range j.Secrets {
		own[sec] = true
	}
	for _, k := range sortedKeys(j.Env) {
		if !EnvNameRe.MatchString(k) {
			add("job %q: env name %q must match %s", name, k, EnvNameRe)
		}
		if EnvTooLong(k, j.Env[k]) {
			add("job %q: env %s is longer than one variable of a process's environment may be (%d bytes with its name)", name, k, MaxEnvEntry)
		}
		// The value is never named: it may be a secret pasted by mistake.
		if strings.Contains(j.Env[k], "${") {
			add("job %q: env %q: job env does not interpolate; use secrets: or the service's env", name, k)
		}
		switch {
		case own[k]:
			add("job %q: env %q is also one of the job's secrets", name, k)
		case serviceSecrets[j.Service][k]:
			add("job %q: env %q is one of service %q's secrets", name, k, j.Service)
		}
	}
}
