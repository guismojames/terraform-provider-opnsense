// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestFirewallFilterRuleModelToAPI(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	ifaces, _ := stringSet(ctx, []string{"wan", "lan"})
	src, _ := stringSet(ctx, []string{"10.0.0.0/24", "192.0.2.1"})

	m := firewallFilterRuleModel{
		Sequence:        types.Int64Unknown(),
		Description:     types.StringValue("Allow DNS"),
		Enabled:         types.BoolValue(true),
		Action:          types.StringValue("pass"),
		Quick:           types.BoolValue(true),
		Interface:       ifaces,
		InterfaceNot:    types.BoolValue(false),
		Direction:       types.StringValue("in"),
		IPProtocol:      types.StringValue("inet"),
		Protocol:        types.StringValue("TCP/UDP"),
		SourceNet:       src,
		SourceNot:       types.BoolValue(true),
		SourcePort:      types.StringValue(""),
		DestinationNet:  anyStringSet(),
		DestinationNot:  types.BoolValue(false),
		DestinationPort: types.StringValue("53"),
		Gateway:         types.StringValue(""),
		Log:             types.BoolValue(false),
		Categories:      emptyStringSet(),
	}

	got, diags := m.body(ctx)
	if diags.HasError() {
		t.Fatal(diags)
	}

	want := ruleWrite{
		Description: "Allow DNS", Enabled: "1", Action: "pass", Quick: "1", Interface: "lan,wan",
		InterfaceNot: "0", Direction: "in", IPProtocol: "inet", Protocol: "TCP/UDP",
		SourceNet: "10.0.0.0/24,192.0.2.1", SourceNot: "1", DestinationNet: "any", DestinationNot: "0",
		DestinationPort: "53", Log: "0",
	}
	if got != want {
		t.Errorf("toAPI = %+v, want %+v", got, want)
	}

	// An unknown sequence is left out; a known one is sent.
	if data, _ := json.Marshal(got); regexp.MustCompile(`"sequence"`).Match(data) {
		t.Errorf("unknown sequence sent: %s", data)
	}

	m.Sequence = types.Int64Value(100)
	if got, _ := m.body(ctx); got.Sequence != "100" {
		t.Errorf("sequence = %q, want 100", got.Sequence)
	}
}

func TestFirewallFilterRuleModelFromAPI(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	raw := json.RawMessage(`{
		"enabled": "1", "sequence": "230", "quick": "1", "interfacenot": "0", "description": "Web & co",
		"action": {"pass": {"value": "Pass", "selected": 0}, "block": {"value": "Block", "selected": 1}},
		"interface": {"lan": {"value": "LAN", "selected": 1}, "wan": {"value": "WAN", "selected": 0}},
		"direction": {"in": {"value": "In", "selected": 1}},
		"ipprotocol": {"inet": {"value": "IPv4", "selected": 0}, "inet46": {"value": "any", "selected": 1}},
		"protocol": {"any": {"value": "any", "selected": 0}, "TCP": {"value": "TCP", "selected": 1}},
		"source_net": "lan,192.0.2.0/24", "source_not": "0", "source_port": "",
		"destination_net": "any", "destination_not": "1", "destination_port": "https",
		"gateway": {"": {"value": "default", "selected": 1}, "WAN_GW": {"value": "WAN_GW", "selected": 0}},
		"log": "1", "categories": [], "statetype": {"keep": {"value": "keep state", "selected": 1}}
	}`)

	var m firewallFilterRuleModel
	if err := m.fromAPI(ctx, raw); err != nil {
		t.Fatal(err)
	}

	if m.Sequence.ValueInt64() != 230 || m.Action.ValueString() != "block" || m.IPProtocol.ValueString() != "inet46" ||
		m.Protocol.ValueString() != "TCP" || m.Gateway.ValueString() != "" || !m.DestinationNot.ValueBool() ||
		!m.Log.ValueBool() || m.DestinationPort.ValueString() != "https" || m.Description.ValueString() != "Web & co" {
		t.Errorf("unexpected scalar values: %+v", m)
	}

	ifaces, _ := sortedStrings(ctx, m.Interface)
	src, _ := sortedStrings(ctx, m.SourceNet)
	dst, _ := sortedStrings(ctx, m.DestinationNet)

	if !reflect.DeepEqual(ifaces, []string{"lan"}) || !reflect.DeepEqual(src, []string{"192.0.2.0/24", "lan"}) ||
		!reflect.DeepEqual(dst, []string{"any"}) || len(m.Categories.Elements()) != 0 {
		t.Errorf("unexpected sets: interface=%v source=%v destination=%v categories=%v", ifaces, src, dst, m.Categories)
	}

	if err := m.fromAPI(ctx, json.RawMessage(`{}`)); !errors.Is(err, errRuleNotFound) {
		t.Errorf("expected errRuleNotFound, got %v", err)
	}
}

func testFirewallFilterRuleConfig(description string, body string) string {
	return fmt.Sprintf(`
resource "opnsense_firewall_filter_rule" "test" {
  description = %q
%s
}
`, description, body)
}

// TestFirewallFilterRuleResource runs the full resource lifecycle against the
// fake API. It needs a HashiCorp Terraform binary but no firewall.
func TestFirewallFilterRuleResource(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	const addr = "opnsense_firewall_filter_rule.test"

	updated := testFirewallFilterRuleConfig("Web <in> & out", `
  sequence         = 500
  action           = "block"
  interface        = ["wan", "lan"]
  protocol         = "TCP"
  source_net       = ["192.0.2.0/24", "198.51.100.7"]
  destination_port = "8000-8080"
  gateway          = "WAN_GW"
  log              = true
`)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if n := fake.ruleCount(); n != 0 {
				return fmt.Errorf("%d rule(s) left after destroy", n)
			}

			return nil
		},
		Steps: []resource.TestStep{
			{
				// Defaults only: the firewall picks the sequence.
				Config: fake.providerConfig() + testFirewallFilterRuleConfig("tf rule", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(addr, "id"),
					resource.TestCheckResourceAttr(addr, "sequence", "1"),
					resource.TestCheckResourceAttr(addr, "action", "pass"),
					resource.TestCheckResourceAttr(addr, "enabled", "true"),
					resource.TestCheckResourceAttr(addr, "quick", "true"),
					resource.TestCheckResourceAttr(addr, "interface.#", "0"),
					resource.TestCheckResourceAttr(addr, "direction", "in"),
					resource.TestCheckResourceAttr(addr, "ip_protocol", "inet"),
					resource.TestCheckResourceAttr(addr, "protocol", "any"),
					resource.TestCheckTypeSetElemAttr(addr, "source_net.*", "any"),
					resource.TestCheckTypeSetElemAttr(addr, "destination_net.*", "any"),
					resource.TestCheckResourceAttr(addr, "gateway", ""),
					resource.TestCheckResourceAttr(addr, "categories.#", "0"),
				),
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: fake.providerConfig() + updated,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "sequence", "500"),
					resource.TestCheckResourceAttr(addr, "action", "block"),
					resource.TestCheckResourceAttr(addr, "interface.#", "2"),
					resource.TestCheckResourceAttr(addr, "protocol", "TCP"),
					resource.TestCheckResourceAttr(addr, "source_net.#", "2"),
					resource.TestCheckResourceAttr(addr, "destination_port", "8000-8080"),
					resource.TestCheckResourceAttr(addr, "gateway", "WAN_GW"),
					resource.TestCheckResourceAttr(addr, "log", "true"),
					resource.TestCheckResourceAttr(addr, "description", "Web <in> & out"),
					fake.checkRuleField("Web <in> & out", "statetype", "keep"),
				),
			},
			{
				// Back to the defaults: emptied attributes are cleared.
				Config: fake.providerConfig() + testFirewallFilterRuleConfig("tf rule", `  sequence = 500`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "interface.#", "0"),
					resource.TestCheckResourceAttr(addr, "gateway", ""),
					resource.TestCheckResourceAttr(addr, "destination_port", ""),
					resource.TestCheckTypeSetElemAttr(addr, "source_net.*", "any"),
				),
			},
			{
				// Deleted outside Terraform: the next plan recreates it.
				PreConfig:          func() { fake.deleteRulesDescribed("tf rule") },
				Config:             fake.providerConfig() + testFirewallFilterRuleConfig("tf rule", `  sequence = 500`),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})

	if fake.applies == 0 {
		t.Error("apply was never called")
	}
}

// checkRuleField checks a stored field of the rule with this description,
// for fields the resource does not manage.
func (f *fakeOPNsense) checkRuleField(description, field, want string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()

		for _, rule := range f.rules {
			if rule["description"] == description {
				if rule[field] != want {
					return fmt.Errorf("rule %q: %s = %q, want %q", description, field, rule[field], want)
				}

				return nil
			}
		}

		return fmt.Errorf("no rule described %q", description)
	}
}

func TestFirewallFilterRuleResourceValidation(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      fake.providerConfig() + testFirewallFilterRuleConfig("bad", `  interface = ["nope"]`),
				ExpectError: regexp.MustCompile(`rule\.interface:\s+Option not in list`),
			},
			{
				Config:        fake.providerConfig() + testFirewallFilterRuleConfig("bad", ""),
				ResourceName:  "opnsense_firewall_filter_rule.test",
				ImportState:   true,
				ImportStateId: "not-a-uuid",
				ExpectError:   regexp.MustCompile(`Expected the UUID of the firewall filter rule`),
			},
		},
	})
}

// TestAccFirewallFilterRuleResource runs against the real OPNsense instance
// of the OPNSENSE_* variables (TF_ACC=1, make testacc). The rule it creates,
// described tfacc_<random>, only matches documentation networks
// (192.0.2.0/24 and 198.51.100.0/24, RFC 5737): it cannot block real traffic.
func TestAccFirewallFilterRuleResource(t *testing.T) {
	description := "tfacc_" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	const addr = "opnsense_firewall_filter_rule.test"

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testFirewallFilterRuleConfig(description, `
  enabled         = false
  action          = "block"
  source_net      = ["192.0.2.0/24"]
  destination_net = ["198.51.100.0/24"]
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(addr, "id"),
					resource.TestCheckResourceAttrSet(addr, "sequence"),
					resource.TestCheckResourceAttr(addr, "enabled", "false"),
					resource.TestCheckResourceAttr(addr, "interface.#", "0"),
				),
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: testFirewallFilterRuleConfig(description+" & update", `
  action           = "block"
  protocol         = "TCP"
  source_net       = ["192.0.2.0/24"]
  destination_net  = ["198.51.100.0/24"]
  destination_port = "443"
  log              = true
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "enabled", "true"),
					resource.TestCheckResourceAttr(addr, "protocol", "TCP"),
					resource.TestCheckResourceAttr(addr, "destination_port", "443"),
				),
			},
		},
	})
}
