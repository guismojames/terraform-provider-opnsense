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

func TestGatewayModel(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	// Shape of a getGateway answer of OPNsense 26.7.
	raw := json.RawMessage(`{"disabled": "0", "name": "VPC_OUT", "descr": "VPC router & <lan>",
		"interface": {"wan": {"value": "WAN", "selected": 0}, "lan": {"value": "LAN", "selected": 1}},
		"ipprotocol": {"inet": {"value": "IPv4", "selected": 1}, "inet6": {"value": "IPv6", "selected": 0}},
		"gateway": "169.254.169.254", "defaultgw": "0", "fargw": "0", "monitor_disable": "1",
		"monitor_noroute": "0", "monitor_killstates": "0", "monitor_killstates_priority": "0", "monitor": "",
		"force_down": "0", "nosync": "0", "priority": "255", "weight": "1", "latencylow": "", "latencyhigh": "600",
		"losslow": "", "losshigh": "", "interval": "", "time_period": "", "loss_interval": "", "data_length": ""}`)

	var m gatewayModel
	if err := m.fromAPI(ctx, raw); err != nil {
		t.Fatal(err)
	}

	if m.Name.ValueString() != "VPC_OUT" || m.Interface.ValueString() != "lan" || m.IPProtocol.ValueString() != "inet" ||
		!m.Enabled.ValueBool() || !m.MonitorDisable.ValueBool() || m.Priority.ValueInt64() != 255 ||
		m.LatencyHigh.ValueInt64() != 600 || !m.LatencyLow.IsNull() {
		t.Errorf("unexpected values: %+v", m)
	}

	body, diags := m.toAPI(ctx)
	if diags.HasError() {
		t.Fatal(diags)
	}

	w, _ := body.(gatewayWrite)
	if w.Disabled != "0" || w.Interface != "lan" || w.LatencyHigh != "600" || w.LatencyLow != "" || w.Priority != "255" {
		t.Errorf("unexpected body: %+v", w)
	}

	// The form of a new gateway, answered for an identifier that is not a version 4 UUID.
	if err := m.fromAPI(ctx, json.RawMessage(`{"name": "", "interface": {}, "ipprotocol": {}}`)); err == nil {
		t.Error("expected an error for a gateway without name")
	}
}

const gatewayTestConfig = `
resource "opnsense_routing_gateway" "test" {
  name        = %[1]q
  interface   = %[2]q
  gateway     = %[3]q
  description = %[4]q
  enabled     = false
  %[5]s
}
`

// TestGatewayResource runs the lifecycle of a gateway against the fake API.
func TestGatewayResource(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	config := func(name, gateway, extra string) string {
		return fake.providerConfig() + fmt.Sprintf(gatewayTestConfig, name, "lan", gateway, "test gateway", extra)
	}

	var firstID string

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if n := len(fake.gateways.rules); n != 0 {
				return fmt.Errorf("%d gateway(s) left after destroy", n)
			}

			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config("TEST_GW", "192.0.2.10", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "ip_protocol", "inet"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "enabled", "false"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "default_gateway", "false"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "monitor_disable", "true"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "priority", "255"),
					resource.TestCheckNoResourceAttr("opnsense_routing_gateway.test", "latency_low"),
					func(s *terraform.State) error {
						firstID = s.RootModule().Resources["opnsense_routing_gateway.test"].Primary.ID

						return nil
					},
				),
			},
			{ResourceName: "opnsense_routing_gateway.test", ImportState: true, ImportStateVerify: true},
			{
				ResourceName: "opnsense_routing_gateway.test", ImportState: true, ImportStateVerify: true,
				ImportStateId: "TEST_GW",
			},
			{
				ResourceName: "opnsense_routing_gateway.test", ImportState: true, ImportStateId: "WAN_DHCP",
				ExpectError: regexp.MustCompile(`Gateway not manageable through the API`),
			},
			{
				ResourceName: "opnsense_routing_gateway.test", ImportState: true, ImportStateId: "NO_SUCH_GW",
				ExpectError: regexp.MustCompile(`No gateway has the UUID or the name "NO_SUCH_GW"`),
			},
			{
				Config: config("TEST_GW", "192.0.2.11", `weight = 3
  latency_low  = 100
  latency_high = 400`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "gateway", "192.0.2.11"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "weight", "3"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "latency_low", "100"),
					resource.TestCheckResourceAttrWith("opnsense_routing_gateway.test", "id", func(id string) error {
						if id != firstID {
							return fmt.Errorf("the gateway was replaced: %s, then %s", firstID, id)
						}

						return nil
					}),
				),
			},
			{
				// OPNsense does not allow renaming: the gateway is replaced.
				Config: config("TEST_GW2", "192.0.2.11", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "name", "TEST_GW2"),
					resource.TestCheckResourceAttrWith("opnsense_routing_gateway.test", "id", func(id string) error {
						if id == firstID {
							return fmt.Errorf("the gateway was not replaced")
						}

						return nil
					}),
				),
			},
			{
				Config:      config("TEST_GW2", "2001:db8::1", ""),
				ExpectError: regexp.MustCompile(`gateway_item\.gateway:\s+Invalid\s+IPv4\s+address`),
			},
		},
	})

	if fake.gatewayReconfigures == 0 {
		t.Error("routing/settings/reconfigure was never called")
	}
}

// TestAccGatewayResource runs against the real OPNsense instance of the
// OPNSENSE_* variables (TF_ACC=1, make testacc). The gateway, named
// tfacc_<random> on the lan interface with a documentation address
// (RFC 5737), stays disabled, with the lowest priority and no route using
// it: OPNsense skips it when choosing the default route.
func TestAccGatewayResource(t *testing.T) {
	name := "tfacc_" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	address := fmt.Sprintf("192.0.2.%d", acctest.RandIntRange(1, 254))
	config := func(extra string) string {
		return fmt.Sprintf(gatewayTestConfig, name, "lan", address, name, extra)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config(""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("opnsense_routing_gateway.test", "id"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "enabled", "false"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "priority", "255"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "default_gateway", "false"),
				),
			},
			{ResourceName: "opnsense_routing_gateway.test", ImportState: true, ImportStateVerify: true},
			{
				ResourceName: "opnsense_routing_gateway.test", ImportState: true, ImportStateVerify: true,
				ImportStateId: name,
			},
			{
				Config: config(`weight = 3
  latency_low  = 100
  latency_high = 400`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "weight", "3"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "latency_high", "400"),
					resource.TestCheckResourceAttr("opnsense_routing_gateway.test", "enabled", "false"),
				),
			},
		},
	})
}
