package upgrade

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRandomName(t *testing.T) {
	at := time.Date(2026, 12, 16, 15, 30, 0, 0, time.UTC)
	for s, want := range map[string]bool{
		"1234567": true, "4294967295": true, "3735928559": true, "987654321": true,
		"":  false,
		"1": false, "2": false, "42": false, "161226": false, // a count, a short date
		"0123456789": false, "4294967296": false, "12345678901": false, "-1234567": false, "12345x7": false,
		"20261216": false, "16122026": false, "12162026": false, "2026350": false, // dates
		"2612161530": false, "1612261530": false, // with the time
		"1797434000": false, "1797000000": false, // seconds, now
		"1234567890": true, // seconds, in 2009
		// Down to the hour, and without a year, near at.
		"2026121615": false, "1612202615": false, "1216202615": false, "26121615": false, "16122615": false, "12162615": false,
		"12161530": false, "16121530": false, "1216153012": false, "1612153012": false,
		"2019121615": true, "1103153012": true, "11031530": true, // far from it
	} {
		if got := RandomName(s, at); got != want {
			t.Errorf("%q: %v, want %v", s, got, want)
		}
	}
	// Around New Year the year that is meant is the nearest one.
	for s, at := range map[string]time.Time{
		"12312359": time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC),
		"31122359": time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC),
	} {
		if RandomName(s, at) {
			t.Errorf("%q passes at %v", s, at)
		}
	}
	// What the library makes passes: 1,000 of them, with the few in doubt.
	doubt := 0
	dir := t.TempDir()
	for range 1000 {
		f, err := os.CreateTemp(dir, "x-*")
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		os.Remove(f.Name())
		if !RandomName(strings.TrimPrefix(filepath.Base(f.Name()), "x-"), time.Now()) {
			doubt++
		}
	}
	if doubt > 20 {
		t.Errorf("%d of 1000 real names are in doubt", doubt)
	}
}
