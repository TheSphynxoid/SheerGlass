package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// A 500 names its journal line: the answer's error_id is the id the error
// was logged under, and the error's text never reaches the answer.
func TestInternalErrorNamesItsLogLine(t *testing.T) {
	var logged bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(orig)

	for name, answer := range map[string]func(http.ResponseWriter, error){
		"internalError": internalError,
		"serviceError":  serviceError,
	} {
		logged.Reset()
		w := httptest.NewRecorder()
		answer(w, errors.New("disk on fire at /var/lib/sheerglass"))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("%s: status %d", name, w.Code)
		}
		var eb ErrorBody
		if err := json.Unmarshal(w.Body.Bytes(), &eb); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if eb.Code != CodeInternal || eb.Error != "internal error" {
			t.Errorf("%s: body %+v", name, eb)
		}
		if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(eb.ErrorID) {
			t.Errorf("%s: error_id %q", name, eb.ErrorID)
		}
		if want := "error " + eb.ErrorID + ": disk on fire"; !strings.Contains(logged.String(), want) {
			t.Errorf("%s: log %q lacks %q", name, logged.String(), want)
		}
		if strings.Contains(w.Body.String(), "disk on fire") {
			t.Errorf("%s: the answer carries the error: %s", name, w.Body.String())
		}
	}
	e := &Error{Status: 500, Message: "internal error", Code: CodeInternal, ErrorID: "3f9a1c2b7e40"}
	if got := e.Error(); !strings.Contains(got, "3f9a1c2b7e40") {
		t.Errorf("client error %q does not name the id", got)
	}
}
