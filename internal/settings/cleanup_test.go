package settings

import "testing"

// The cleanup keys refuse a time that is not HH:MM of a day and numbers
// outside their ranges, and keep their defaults.
func TestCleanupSettingsValidate(t *testing.T) {
	cases := []struct {
		key string
		v   any
		ok  bool
	}{
		{"cleanup.time", "04:00", true},
		{"cleanup.time", "23:59", true},
		{"cleanup.time", "00:00", true},
		{"cleanup.time", "25:00", false},
		{"cleanup.time", "24:00", false},
		{"cleanup.time", "4:00", false},
		{"cleanup.time", "04:60", false},
		{"cleanup.time", "", false},
		{"cleanup.threshold", 80, true},
		{"cleanup.threshold", 50, true},
		{"cleanup.threshold", 99, true},
		{"cleanup.threshold", 100, false},
		{"cleanup.threshold", 49, false},
		{"cleanup.keep", 1, true},
		{"cleanup.keep", 20, true},
		{"cleanup.keep", 0, false},
		{"cleanup.keep", 21, false},
	}
	for _, c := range cases {
		e, ok := Lookup(c.key)
		if !ok {
			t.Fatalf("%s is not a setting", c.key)
		}
		if err := e.Validate(c.v); (err == nil) != c.ok {
			t.Errorf("%s=%v: %v, want ok=%v", c.key, c.v, err, c.ok)
		}
	}
	s, err := Build(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Cleanup != (Cleanup{Time: "04:00", Threshold: 80, Keep: 3}) {
		t.Errorf("defaults = %+v", s.Cleanup)
	}
}
