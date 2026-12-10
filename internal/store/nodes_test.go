package store

import (
	"context"
	"testing"
)

// RollingNodeReports names one organisation's rolling nodes' reports: two
// organisations hold a node of the same id, rolling in one alone, and a
// second node that is not rolling.
func TestRollingNodeReportsStayInOrg(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	shop, err := s.CreateOrg(ctx, "shop", "shop")
	if err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"default", shop.ID} {
		for _, id := range []string{"n1", "n2"} {
			if err := s.UpsertNode(ctx, org, Node{ID: id, Name: id, Arch: "amd64"}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.DB().Exec(`INSERT INTO node_reports(org_id, node_id, body, at) VALUES(?,?,?,0)`,
				org, id, org+"/"+id); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.SetNodeRolling(ctx, "default", "n1", true); err != nil {
		t.Fatal(err)
	}
	got, err := s.RollingNodeReports(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].NodeID != "n1" || got[0].Body != "default/n1" {
		t.Errorf("default's rolling reports = %+v, want default/n1 alone", got)
	}
	if got, err := s.RollingNodeReports(ctx, shop.ID); err != nil || len(got) != 0 {
		t.Errorf("shop's rolling reports = %+v, %v; want none (its n1 is not rolling)", got, err)
	}
}
