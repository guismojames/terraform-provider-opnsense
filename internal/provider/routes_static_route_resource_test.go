// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestStaticRouteModel(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	// Shape of a getroute answer of OPNsense 26.7.
	raw := json.RawMessage(`{"network": "10.0.0.0/8", "descr": "RFC1918 & <lan>", "enabled": "1",
		"gateway": {"Null4": {"value": "Null4 - 127.0.0.1", "selected": 0},
			"VPC_OUT": {"value": "VPC_OUT - 169.254.169.254", "selected": 1}}}`)

	var m staticRouteModel
	if err := m.fromAPI(ctx, raw); err != nil {
		t.Fatal(err)
	}

	if m.Network.ValueString() != "10.0.0.0/8" || m.Gateway.ValueString() != "VPC_OUT" ||
		m.Description.ValueString() != "RFC1918 & <lan>" || !m.Enabled.ValueBool() {
		t.Errorf("unexpected values: %+v", m)
	}

	body, diags := m.toAPI(ctx)
	if diags.HasError() {
		t.Fatal(diags)
	}

	if w, _ := body.(staticRouteWrite); w != (staticRouteWrite{
		Network: "10.0.0.0/8", Gateway: "VPC_OUT", Description: "RFC1918 & <lan>", Enabled: "1",
	}) {
		t.Errorf("unexpected body: %+v", w)
	}
}

const staticRouteTestConfig = `
resource "opnsense_routes_static_route" "test" {
  network     = %[1]q
  gateway     = %[2]q
  description = %[3]q
  %[4]s
}
`

// TestStaticRouteResource runs the lifecycle of a static route against the fake API.
func TestStaticRouteResource(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	config := func(network, gateway, extra string) string {
		return fake.providerConfig() + fmt.Sprintf(staticRouteTestConfig, network, gateway, "test route", extra)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if n := len(fake.routes.rules); n != 0 {
				return fmt.Errorf("%d static route(s) left after destroy", n)
			}

			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config("198.51.100.0/24", "Null4", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("opnsense_routes_static_route.test", "id"),
					resource.TestCheckResourceAttr("opnsense_routes_static_route.test", "gateway", "Null4"),
					resource.TestCheckResourceAttr("opnsense_routes_static_route.test", "enabled", "true"),
				),
			},
			{ResourceName: "opnsense_routes_static_route.test", ImportState: true, ImportStateVerify: true},
			{
				Config: config("203.0.113.0/24", "WAN_GW", `enabled = false`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_routes_static_route.test", "network", "203.0.113.0/24"),
					resource.TestCheckResourceAttr("opnsense_routes_static_route.test", "gateway", "WAN_GW"),
					resource.TestCheckResourceAttr("opnsense_routes_static_route.test", "enabled", "false"),
				),
			},
			{
				// RFC 5549: an IPv4 network may use an IPv6 gateway.
				Config: config("203.0.113.0/24", "WAN_GW6", ""),
				Check:  resource.TestCheckResourceAttr("opnsense_routes_static_route.test", "gateway", "WAN_GW6"),
			},
			{
				Config:      config("2001:db8:10::/48", "WAN_GW", ""),
				ExpectError: regexp.MustCompile(`route\.gateway:\s+Specify\s+a\s+valid\s+gateway`),
			},
			{
				Config:      config("203.0.113.0/24", "NO_SUCH_GW", ""),
				ExpectError: regexp.MustCompile(`route\.gateway`),
			},
		},
	})

	if fake.routeReconfigures == 0 {
		t.Error("routes/routes/reconfigure was never called")
	}
}

// TestAccStaticRouteResource runs against the real OPNsense instance of the
// OPNSENSE_* variables (TF_ACC=1, make testacc). The route, described
// tfacc_<random>, sends documentation networks (RFC 5737) to the Null4
// gateway, which discards the traffic: it cannot divert real traffic.
func TestAccStaticRouteResource(t *testing.T) {
	tag := "tfacc_" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	config := func(network, extra string) string {
		return fmt.Sprintf(staticRouteTestConfig, network, "Null4", tag, extra)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config("198.51.100.0/24", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("opnsense_routes_static_route.test", "id"),
					resource.TestCheckResourceAttr("opnsense_routes_static_route.test", "gateway", "Null4"),
					resource.TestCheckResourceAttr("opnsense_routes_static_route.test", "enabled", "true"),
				),
			},
			{ResourceName: "opnsense_routes_static_route.test", ImportState: true, ImportStateVerify: true},
			{
				Config: config("203.0.113.0/24", `enabled = false`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_routes_static_route.test", "network", "203.0.113.0/24"),
					resource.TestCheckResourceAttr("opnsense_routes_static_route.test", "enabled", "false"),
				),
			},
		},
	})
}
