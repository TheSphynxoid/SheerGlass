package upgrade

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Copies of the state database that something left. Whoever removes one,
// the server in its own folder or an upgrade in root's, removes only what
// SheerGlass certainly made, and names the rest (LeftAlone).

// LeftAlone says that path, which may be a copy of the state database, was not
// removed. Every place that passes one over says it so.
func LeftAlone(path, why string) string {
	return fmt.Sprintf("%s was left alone: %s. If it holds a copy of the state database that nobody needs, remove it yourself", path, why)
}

// WhyNotOurs is the reason for LeftAlone when a name alone raises the doubt.
const WhyNotOurs = "SheerGlass may not have made it"

// RandomName reports whether s is certainly the number that os.CreateTemp and
// os.MkdirTemp put into a name: a random one of 32 bits. at is when the file was
// made. People number and date their copies, so a small number, a date, and a
// time near at are in doubt, and then it is false. Of real ones, one in some
// thousands is in doubt too.
func RandomName(s string, at time.Time) bool {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > math.MaxUint32 || s != strconv.FormatUint(n, 10) || len(s) < 7 {
		return false
	}
	near := func(t time.Time) bool { return t.Sub(at).Abs() < 7*24*time.Hour }
	// The year is there in full: hardly any random number reads as one.
	for _, layout := range []string{"20060102", "02012006", "01022006", "2006002"} {
		if t, err := time.Parse(layout, s); err == nil && t.Year() >= 2000 && t.Year() < 2100 {
			return false
		}
	}
	for _, layout := range []string{"0601021504", "0201061504", "0102061504"} {
		if t, err := time.Parse(layout, s); err == nil && near(t) {
			return false
		}
	}
	return !near(time.Unix(int64(n), 0))
}

// restoreCopyMark is between the database's name and the number in the name
// of what a rollback writes beside it (writeBesideDB).
const restoreCopyMark = ".restore-"

// IsRestoreCopy reports whether name is what a rollback writes beside the
// database db before it takes its place; ours is false when it has that form and
// is still in doubt (RandomName).
func IsRestoreCopy(name, db string, at time.Time) (form, ours bool) {
	n, ok := strings.CutPrefix(name, "."+db+restoreCopyMark)
	if !ok || n == "" || strings.Trim(n, "0123456789") != "" {
		return false, false
	}
	return true, RandomName(n, at)
}
