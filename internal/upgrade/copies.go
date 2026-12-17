package upgrade

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"path/filepath"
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
// time near at are in doubt, and then it is false. Of real ones, about one in a
// thousand is in doubt too.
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
	for _, layout := range []string{"0601021504", "0201061504", "0102061504", // to the minute
		"2006010215", "0201200615", "0102200615", "06010215", "02010615", "01020615"} { // to the hour
		if t, err := time.Parse(layout, s); err == nil && near(t) {
			return false
		}
	}
	for _, layout := range []string{"01021504", "02011504", "0102150405", "0201150405"} {
		t, err := time.Parse(layout, s)
		if err != nil {
			continue
		}
		for year := at.Year() - 1; year <= at.Year()+1; year++ { // around New Year it is the nearest one
			if near(time.Date(year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC)) {
				return false
			}
		}
	}
	return !near(time.Unix(int64(n), 0))
}

// restoreCopyMark is between the database's name and the number in the name
// of what a rollback wrote beside it before v0.20.0: os.CreateTemp's number,
// which keeps the doubt rule (RandomName).
const restoreCopyMark = ".restore-"

// restoreCopyOurs is between the database's name and the 16 hex digits of
// what a rollback writes beside it now (writeBesideDB): a form nobody else
// gives, so it is certainly ours, whatever its time.
const restoreCopyOurs = ".restore-sg-"

// restoreCopyDigits is how many lowercase hex digits follow restoreCopyOurs.
const restoreCopyDigits = 16

// IsRestoreCopy reports whether name is what a rollback writes beside the
// database db before it takes its place; ours is false when it has the old
// form and is still in doubt (RandomName).
func IsRestoreCopy(name, db string, at time.Time) (form, ours bool) {
	if h, ok := strings.CutPrefix(name, "."+db+restoreCopyOurs); ok {
		if len(h) != restoreCopyDigits || strings.Trim(h, "0123456789abcdef") != "" {
			return false, false
		}
		return true, true
	}
	n, ok := strings.CutPrefix(name, "."+db+restoreCopyMark)
	if !ok || n == "" || strings.Trim(n, "0123456789") != "" {
		return false, false
	}
	return true, RandomName(n, at)
}

// restoreCopyName is a new name in restoreCopyOurs' form, beside db.
func restoreCopyName(db string) (string, error) {
	var b [restoreCopyDigits / 2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(db), "."+filepath.Base(db)+restoreCopyOurs+hex.EncodeToString(b[:])), nil
}
