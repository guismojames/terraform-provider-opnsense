// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestFirewallDestinationNATRuleModel(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	ifaces, _ := stringSet(ctx, []string{"wan"})

	m := firewallDestinationNATRuleModel{
		Sequence: types.Int64Unknown(), Description: types.StringValue("ssh"), Enabled: types.BoolValue(false),
		NoRDR: types.BoolValue(false), Interface: ifaces, IPProtocol: types.StringValue("any"),
		Protocol: types.StringValue("TCP"), SourceNet: types.StringValue("any"), SourceNot: types.BoolValue(false),
		SourcePort: types.StringValue(""), DestinationNet: types.StringValue("wanip"),
		DestinationNot: types.BoolValue(true), DestinationPort: types.StringValue("2222"),
		Target: types.StringValue("192.0.2.10"), LocalPort: types.StringValue("22"), Log: types.BoolValue(true),
		NATReflection: types.StringValue(""), FilterRuleAssociation: types.StringValue("pass"),
	}

	body, diags := m.body(ctx)
	if diags.HasError() {
		t.Fatal(diags)
	}

	data, _ := json.Marshal(body)
	want := `{"descr":"ssh","disabled":"1","nordr":"0","interface":"wan","ipprotocol":"","protocol":"TCP",` +
		`"source":{"network":"any","port":"","not":"0"},"destination":{"network":"wanip","port":"2222","not":"1"},` +
		`"target":"192.0.2.10","local-port":"22","log":"1","natreflection":"","pass":"pass"}`

	if string(data) != want {
		t.Errorf("body =\n%s\nwant\n%s", data, want)
	}

	// The API lower-cases the protocol and answers "" for any.
	raw := json.RawMessage(`{"sequence": "300", "descr": "ssh", "disabled": "1", "nordr": "0",
		"interface": {"wan": {"value": "WAN", "selected": 1}, "lan": {"value": "LAN", "selected": 0}},
		"ipprotocol": {"": {"value": "any", "selected": 1}, "inet": {"value": "IPv4", "selected": 0}},
		"protocol": {"": {"value": "any", "selected": 0}, "tcp": {"value": "TCP", "selected": 1}},
		"source": {"network": "any", "address": "", "port": "", "not": "0"},
		"destination": {"network": "wanip", "address": "", "port": "2222", "not": "1"},
		"target": "192.0.2.10", "local-port": "22", "log": "1",
		"natreflection": {"": {"value": "default", "selected": 1}},
		"pass": {"": {"value": "Manual", "selected": 0}, "pass": {"value": "Pass", "selected": 1}},
		"category": []}`)

	if err := m.fromAPI(ctx, raw); err != nil {
		t.Fatal(err)
	}

	if m.Sequence.ValueInt64() != 300 || m.Enabled.ValueBool() || m.IPProtocol.ValueString() != "any" ||
		m.Protocol.ValueString() != "TCP" || m.DestinationPort.ValueString() != "2222" || !m.DestinationNot.ValueBool() ||
		m.FilterRuleAssociation.ValueString() != "pass" || m.NATReflection.ValueString() != "" {
		t.Errorf("unexpected values: %+v", m)
	}

	// Without a prior value (import), the API case is kept.
	m.Protocol = types.StringNull()
	if err := m.fromAPI(ctx, raw); err != nil || m.Protocol.ValueString() != "tcp" {
		t.Errorf("protocol after import = %v (%v), want tcp", m.Protocol, err)
	}

	if err := m.fromAPI(ctx, json.RawMessage(`{}`)); err != errRuleNotFound {
		t.Errorf("expected errRuleNotFound, got %v", err)
	}
}

func TestFirewallSourceNATRuleModel(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	raw := json.RawMessage(`{"sequence": "100", "description": "out", "enabled": "1", "nonat": "0",
		"interface": {"wan": {"value": "WAN", "selected": 1}, "lan": {"value": "LAN", "selected": 0}},
		"ipprotocol": {"inet": {"value": "IPv4", "selected": 1}, "inet6": {"value": "IPv6", "selected": 0}},
		"protocol": {"any": {"value": "any", "selected": 1}},
		"source_net": "RFC1918", "source_not": "0", "source_port": "", "destination_net": "any",
		"destination_not": "0", "destination_port": "", "target": "wanip", "target_port": "", "log": "0",
		"categories": [], "staticnatport": "0"}`)

	var m firewallSourceNATRuleModel
	if err := m.fromAPI(ctx, raw); err != nil {
		t.Fatal(err)
	}

	if m.Interface.ValueString() != "wan" || m.SourceNet.ValueString() != "RFC1918" ||
		m.Target.ValueString() != "wanip" || len(m.Categories.Elements()) != 0 || m.Sequence.ValueInt64() != 100 {
		t.Errorf("unexpected values: %+v", m)
	}

	body, _ := m.body(ctx)
	if body.Interface != "wan" || body.Sequence != "100" || body.Categories != "" || body.Enabled != "1" {
		t.Errorf("unexpected body: %+v", body)
	}
}

// TestFirewallSourceNATRuleResource runs the full lifecycle against the fake API.
func TestFirewallSourceNATRuleResource(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	const addr = "opnsense_firewall_source_nat_rule.test"

	config := func(body string) string {
		return fake.providerConfig() + fmt.Sprintf(`
resource "opnsense_firewall_source_nat_rule" "test" {
  interface = "wan"
%s
}
`, body)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if n := fake.natRuleCount("source_nat"); n != 0 {
				return fmt.Errorf("%d rule(s) left after destroy", n)
			}

			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config(`  description = "Out & <in>"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(addr, "id"),
					resource.TestCheckResourceAttr(addr, "sequence", "100"),
					resource.TestCheckResourceAttr(addr, "enabled", "true"),
					resource.TestCheckResourceAttr(addr, "ip_protocol", "inet"),
					resource.TestCheckResourceAttr(addr, "protocol", "any"),
					resource.TestCheckResourceAttr(addr, "source_net", "any"),
					resource.TestCheckResourceAttr(addr, "target", ""),
					resource.TestCheckResourceAttr(addr, "description", "Out & <in>"),
				),
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: config(`
  sequence    = 50
  protocol    = "UDP"
  source_net  = "192.0.2.0/24"
  source_port = "5060"
  target      = "wanip"
  target_port = "5060"
  no_nat      = true
  log         = true
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "sequence", "50"),
					resource.TestCheckResourceAttr(addr, "protocol", "UDP"),
					resource.TestCheckResourceAttr(addr, "source_net", "192.0.2.0/24"),
					resource.TestCheckResourceAttr(addr, "target_port", "5060"),
					resource.TestCheckResourceAttr(addr, "no_nat", "true"),
				),
			},
			{
				// Deleted outside Terraform: the next plan recreates it.
				PreConfig:          func() { fake.deleteNATRules("source_nat") },
				Config:             config(`  sequence = 50`),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})

	if fake.nat["source_nat"].applies == 0 {
		t.Error("apply was never called")
	}
}

// TestFirewallDestinationNATRuleResource runs the full lifecycle against the fake API.
func TestFirewallDestinationNATRuleResource(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	const addr = "opnsense_firewall_destination_nat_rule.test"

	config := func(body string) string {
		return fake.providerConfig() + fmt.Sprintf(`
resource "opnsense_firewall_destination_nat_rule" "test" {
  description = "ssh"
%s
}
`, body)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if n := fake.natRuleCount("d_nat"); n != 0 {
				return fmt.Errorf("%d rule(s) left after destroy", n)
			}

			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config(`
  interface        = ["wan"]
  protocol         = "tcp"
  destination_net  = "wanip"
  destination_port = "2222"
  target           = "192.0.2.10"
  local_port       = "22"
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(addr, "id"),
					resource.TestCheckResourceAttr(addr, "sequence", "100"),
					resource.TestCheckResourceAttr(addr, "enabled", "true"),
					resource.TestCheckResourceAttr(addr, "ip_protocol", "any"),
					resource.TestCheckResourceAttr(addr, "protocol", "tcp"),
					resource.TestCheckResourceAttr(addr, "source_net", "any"),
					resource.TestCheckResourceAttr(addr, "destination_port", "2222"),
					resource.TestCheckResourceAttr(addr, "filter_rule_association", ""),
				),
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				// Upper-case protocol: stored lower-cased, no diff.
				Config: config(`
  enabled                 = false
  interface               = ["wan", "opt1"]
  ip_protocol             = "inet"
  protocol                = "TCP/UDP"
  source_net              = "192.0.2.0/24"
  destination_net         = "wanip"
  destination_port        = "8000-8080"
  target                  = "192.0.2.20"
  local_port              = "8000"
  nat_reflection          = "disable"
  filter_rule_association = "pass"
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "enabled", "false"),
					resource.TestCheckResourceAttr(addr, "interface.#", "2"),
					resource.TestCheckResourceAttr(addr, "protocol", "TCP/UDP"),
					resource.TestCheckResourceAttr(addr, "nat_reflection", "disable"),
					resource.TestCheckResourceAttr(addr, "filter_rule_association", "pass"),
				),
			},
			{
				// No redirection: target and port cleared.
				Config: config(`
  interface = ["wan"]
  no_rdr    = true
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "no_rdr", "true"),
					resource.TestCheckResourceAttr(addr, "target", ""),
					resource.TestCheckResourceAttr(addr, "protocol", "any"),
					resource.TestCheckResourceAttr(addr, "ip_protocol", "any"),
				),
			},
			{
				Config:      config(`  interface = ["wan"]` + "\n" + `  no_rdr = true` + "\n" + `  target = "192.0.2.1"`),
				ExpectError: regexp.MustCompile(`rule\.target:\s+Target must be empty`),
			},
		},
	})

	if fake.nat["d_nat"].applies == 0 {
		t.Error("apply was never called")
	}
}

// TestAccFirewallSourceNATRuleResource runs against the real OPNsense
// instance of the OPNSENSE_* variables (TF_ACC=1, make testacc). The rule,
// described tfacc_<random>, is created disabled on wan and only matches
// documentation networks (RFC 5737): it cannot translate real traffic.
func TestAccFirewallSourceNATRuleResource(t *testing.T) {
	description := "tfacc_" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	const addr = "opnsense_firewall_source_nat_rule.test"

	config := func(enabled bool, protocol string) string {
		return fmt.Sprintf(`
resource "opnsense_firewall_source_nat_rule" "test" {
  description     = %q
  enabled         = %t
  interface       = "wan"
  protocol        = %q
  source_net      = "192.0.2.0/24"
  destination_net = "198.51.100.0/24"
  no_nat          = true
}
`, description, enabled, protocol)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config(false, "any"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(addr, "id"),
					resource.TestCheckResourceAttrSet(addr, "sequence"),
					resource.TestCheckResourceAttr(addr, "enabled", "false"),
				),
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: config(true, "TCP"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "enabled", "true"),
					resource.TestCheckResourceAttr(addr, "protocol", "TCP"),
				),
			},
		},
	})
}

// TestAccFirewallDestinationNATRuleResource runs against the real OPNsense
// instance of the OPNSENSE_* variables (TF_ACC=1, make testacc). The port
// forward, described tfacc_<random>, only matches a documentation
// destination (198.51.100.10, RFC 5737) and redirects to another one
// (192.0.2.10): it cannot redirect real traffic.
func TestAccFirewallDestinationNATRuleResource(t *testing.T) {
	description := "tfacc_" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	const addr = "opnsense_firewall_destination_nat_rule.test"

	config := func(enabled bool, port string) string {
		return fmt.Sprintf(`
resource "opnsense_firewall_destination_nat_rule" "test" {
  description      = %q
  enabled          = %t
  interface        = ["wan"]
  ip_protocol      = "inet"
  protocol         = "tcp"
  destination_net  = "198.51.100.10"
  destination_port = %q
  target           = "192.0.2.10"
  local_port       = "443"
}
`, description, enabled, port)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config(false, "8443"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(addr, "id"),
					resource.TestCheckResourceAttrSet(addr, "sequence"),
					resource.TestCheckResourceAttr(addr, "enabled", "false"),
					resource.TestCheckResourceAttr(addr, "protocol", "tcp"),
				),
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: config(true, "8000-8443"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "enabled", "true"),
					resource.TestCheckResourceAttr(addr, "destination_port", "8000-8443"),
				),
			},
		},
	})
}

func TestFirewallOneToOneNATRuleModel(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	raw := json.RawMessage(`{"sequence": "100", "description": "site", "enabled": "1", "log": "0",
		"interface": {"wan": {"value": "WAN", "selected": 0}, "enc0": {"value": "IPsec", "selected": 1}},
		"type": {"binat": {"value": "BINAT", "selected": 1}, "nat": {"value": "NAT", "selected": 0}},
		"source_net": "10.0.0.0/24", "source_not": "0", "destination_net": "any", "destination_not": "0",
		"external": "192.0.2.0", "natreflection": {"": {"value": "Default", "selected": 1}},
		"categories": {"5f1b": {"value": "TMP-NAV", "selected": 1}}}`)

	var m firewallOneToOneNATRuleModel
	if err := m.fromAPI(ctx, raw); err != nil {
		t.Fatal(err)
	}

	if m.Interface.ValueString() != "enc0" || m.Type.ValueString() != "binat" || m.External.ValueString() != "192.0.2.0" ||
		m.NATReflection.ValueString() != "" || len(m.Categories.Elements()) != 1 {
		t.Errorf("unexpected values: %+v", m)
	}

	body, _ := m.body(ctx)
	if body.Interface != "enc0" || body.SourceNet != "10.0.0.0/24" || body.Categories != "5f1b" || body.Sequence != "100" {
		t.Errorf("unexpected body: %+v", body)
	}
}

// TestFirewallOneToOneNATRuleResource runs the full lifecycle against the fake API.
func TestFirewallOneToOneNATRuleResource(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	category := fake.addCategory("TMP-NAV", "")
	const addr = "opnsense_firewall_one_to_one_nat_rule.test"

	config := func(body string) string {
		return fake.providerConfig() + fmt.Sprintf(`
resource "opnsense_firewall_one_to_one_nat_rule" "test" {
  interface  = "opt1"
  source_net = "10.0.0.0/24"
%s
}
`, body)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if n := fake.natRuleCount("one_to_one"); n != 0 {
				return fmt.Errorf("%d rule(s) left after destroy", n)
			}

			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config(`  external = "192.0.2.0"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(addr, "id"),
					resource.TestCheckResourceAttr(addr, "sequence", "100"),
					resource.TestCheckResourceAttr(addr, "type", "binat"),
					resource.TestCheckResourceAttr(addr, "destination_net", "any"),
					resource.TestCheckResourceAttr(addr, "nat_reflection", ""),
					resource.TestCheckResourceAttr(addr, "categories.#", "0"),
				),
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: config(fmt.Sprintf(`
  external        = "198.51.100.0"
  type            = "nat"
  destination_net = "203.0.113.0/24"
  nat_reflection  = "disable"
  log             = true
  description     = "Site & <NAV>"
  categories      = [%q]
`, category)),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "external", "198.51.100.0"),
					resource.TestCheckResourceAttr(addr, "type", "nat"),
					resource.TestCheckResourceAttr(addr, "nat_reflection", "disable"),
					resource.TestCheckTypeSetElemAttr(addr, "categories.*", category),
					resource.TestCheckResourceAttr(addr, "description", "Site & <NAV>"),
				),
			},
			{
				Config:      config(`  external = "192.0.2.0,192.0.2.1"`),
				ExpectError: regexp.MustCompile(`rule\.external:\s+Please\s+specify`),
			},
		},
	})

	if fake.nat["one_to_one"].applies == 0 {
		t.Error("apply was never called")
	}
}

// TestAccFirewallOneToOneNATRuleResource runs against the real OPNsense
// instance of the OPNSENSE_* variables (TF_ACC=1, make testacc). The rule,
// described tfacc_<random>, is created disabled on wan and maps
// documentation addresses only (192.0.2.10 to 198.51.100.10, RFC 5737): it
// cannot translate real traffic.
func TestAccFirewallOneToOneNATRuleResource(t *testing.T) {
	description := "tfacc_" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	const addr = "opnsense_firewall_one_to_one_nat_rule.test"

	config := func(enabled bool, typ string) string {
		return fmt.Sprintf(`
resource "opnsense_firewall_one_to_one_nat_rule" "test" {
  description = %q
  enabled     = %t
  interface   = "wan"
  type        = %q
  source_net  = "192.0.2.10"
  external    = "198.51.100.10"
}
`, description, enabled, typ)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config(false, "binat"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(addr, "id"),
					resource.TestCheckResourceAttrSet(addr, "sequence"),
					resource.TestCheckResourceAttr(addr, "enabled", "false"),
				),
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: config(true, "nat"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "enabled", "true"),
					resource.TestCheckResourceAttr(addr, "type", "nat"),
				),
			},
		},
	})
}
