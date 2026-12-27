package api

import (
	"context"
	"strings"
	"testing"
)

// gatewaysOutsideTheEdge are what a node may report as sg-edge's gateway
// that is none of ingress.edge_subnet's gateway addresses (.1 and .128 of
// the default subnet): loopback, every address, an outside host, another
// address of the subnet.
var gatewaysOutsideTheEdge = []string{"127.0.0.1", "0.0.0.0", "203.0.113.66", "10.254.254.129"}

// A reported gateway that is none of the edge subnet's gateway addresses is
// never dialled: the routes to the host are closed with gateway-refused,
// and the node's report of the real gateway routes them again.
func TestReportedGatewayOutsideTheEdgeIsNeverDialled(t *testing.T) {
	ctx := context.Background()
	for _, bad := range gatewaysOutsideTheEdge {
		t.Run(bad, func(t *testing.T) {
			f, svc := routedFixture(t, nil)
			if _, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", 9100)}); err != nil {
				t.Fatal(err)
			}
			reportGateway(t, f, bad)
			conf, _ := caddyConf(t, f)
			if strings.Contains(conf, `"`+bad+`:`) || strings.Contains(conf, ":9100\"") {
				t.Errorf("sg-caddy dials a gateway the node reported outside the edge:\n%s", conf)
			}
			if !strings.Contains(conf, "back.example.com") {
				t.Error("the route's host is gone (it must answer the fixed 403)")
			}
			if w := warningOf(t, f, WarnRouteClosed); !strings.Contains(w, "("+RouteGatewayRefused+")") {
				t.Errorf("route-closed warning = %q", w)
			}
			// A deploy waits for a gateway it may dial.
			_, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", 9200)})
			wantRouteRefused(t, "a deploy after the refused report", err, KindConflict, "none of ingress.edge_subnet's gateway addresses")
			reportGateway(t, f, edgeGateway)
			if conf, _ := caddyConf(t, f); !strings.Contains(conf, `"`+edgeGateway+`:9100"`) {
				t.Errorf("not routed again after the real gateway:\n%s", conf)
			}
		})
	}
}

// The public entry is routed to public_listen alone, which is one of the
// edge subnet's gateway addresses; a reported gateway that is none of them
// is not recorded, so it neither moves nor takes the route away.
func TestPublicRouteKeepsItsGatewayOverOneOutsideTheEdge(t *testing.T) {
	for _, mode := range []string{"tunnel", "direct"} {
		t.Run(mode, func(t *testing.T) {
			f, _, _ := publicEntryFixture(t)
			if _, err := enablePublic(t, f, mode); err != nil {
				t.Fatal(err)
			}
			for _, bad := range gatewaysOutsideTheEdge {
				reportGateway(t, f, bad)
				if !routed(t, f, mode) {
					t.Errorf("%s: the public entry is no longer routed", bad)
				}
				if gw, _ := f.srv.service.edgeGW.get(f.nodeID); gw.String() != "10.254.254.1" {
					t.Errorf("%s: the recorded gateway is %v", bad, gw)
				}
				if w := warningOf(t, f, WarnPublicListenNotGateway); w != "" {
					t.Errorf("%s: %s", bad, w)
				}
			}
		})
	}
}
