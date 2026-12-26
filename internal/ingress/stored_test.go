package ingress

import (
	"reflect"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// What CaddyConfig writes, StoredRoutes reads back.
func TestStoredRoutesReadsWhatCaddyConfigWrites(t *testing.T) {
	want := []Route{
		{Domain: "a.example.net", Upstream: "sg-a-web:80"},
		{Domain: "b.example.net", Upstream: "sg-new-b:8080", Fallback: "sg-b:8080", LogPaths: true},
	}
	b, err := CaddyConfig(append([]Route{{Domain: "sign-in.example.net", Upstream: "10.0.0.1:81", HTTPSOnly: true}}, want...), CaddyOptions{EdgeSubnet: "172.31.0.0/24", TwoSlots: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := StoredRoutes(model.Container{Files: []model.File{{Path: CaddyConfigPath, Content: b}}})
	if err != nil || len(got) != 3 || !reflect.DeepEqual(got[1:], want) {
		t.Errorf("StoredRoutes = %+v, %v; want %+v after the public route", got, err, want)
	}
	if !want[1].Dials("sg-b") || !want[1].Dials("sg-new-b") || want[1].Dials("sg-a-web") {
		t.Error("Dials does not tell the route's containers")
	}
	for _, c := range []model.Container{{}, {Files: []model.File{{Path: CaddyConfigPath, Content: []byte("{}")}}}} {
		if _, err := StoredRoutes(c); err == nil {
			t.Error("a container without a configuration of ours is read as one with no routes")
		}
	}
}
