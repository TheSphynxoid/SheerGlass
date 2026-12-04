package api

import (
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
)

func TestZoneForLongestSuffix(t *testing.T) {
	zones := []config.ZoneConf{{ID: "a", Name: "example.com"}, {ID: "b", Name: "eu.example.com"}}
	for _, c := range []struct {
		host, id string
	}{
		{"a.eu.example.com", "b"},
		{"eu.example.com", "b"},
		{"example.com", "a"},
		{"shop.example.com", "a"},
		{"Shop.Example.COM.", "a"},
		{"badexample.com", ""},
		{"example.com.evil.org", ""},
		{"", ""},
	} {
		z, ok := zoneFor(zones, c.host)
		if (c.id != "") != ok || z.ID != c.id {
			t.Errorf("zoneFor(%q) = %+v, %v; want zone %q", c.host, z, ok, c.id)
		}
	}
}
