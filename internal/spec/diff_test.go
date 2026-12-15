package spec

import (
	"reflect"
	"testing"
)

func TestSpecDiff(t *testing.T) {
	old := &App{Name: "galerie", Services: map[string]Service{
		"web":    {Image: "registry.example.net/web:1", Env: map[string]string{"MODE": "prod"}, Secrets: []string{"DB_PASSWORD"}},
		"worker": {Image: "registry.example.net/worker:1"},
	}}
	new := &App{Name: "galerie", Services: map[string]Service{
		"web": {Image: "registry.example.net/web:2", Env: map[string]string{"MODE": "prod", "LEVEL": "debug"},
			Secrets: []string{"DATABASE_PASSWORD"}},
	}}
	want := []Change{
		{Path: "services.web.env.LEVEL", Kind: ChangeAdded, New: "(changed)"},
		{Path: "services.web.image", Kind: ChangeChanged, Old: "registry.example.net/web:1", New: "registry.example.net/web:2"},
		{Path: "services.web.secrets", Kind: ChangeChanged, Old: "DB_PASSWORD", New: "DATABASE_PASSWORD"},
		{Path: "services.worker", Kind: ChangeRemoved},
	}
	if got := Diff(old, new, false); !reflect.DeepEqual(got, want) {
		t.Errorf("Diff without env:\n got %+v\nwant %+v", got, want)
	}
	want[0].New = "debug"
	if got := Diff(old, new, true); !reflect.DeepEqual(got, want) {
		t.Errorf("Diff with env:\n got %+v\nwant %+v", got, want)
	}
	if got := Diff(new, new, true); len(got) != 0 {
		t.Errorf("Diff of a spec with itself = %+v", got)
	}
	fromNothing := []Change{{Path: "name", Kind: ChangeAdded, New: "galerie"}, {Path: "services.web", Kind: ChangeAdded}}
	if got := Diff(nil, new, false); !reflect.DeepEqual(got, fromNothing) {
		t.Errorf("Diff from nothing = %+v, want %+v", got, fromNothing)
	}
}
