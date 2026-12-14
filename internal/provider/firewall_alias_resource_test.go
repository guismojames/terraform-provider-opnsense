// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestFirewallAliasModelToAPI(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	content, _ := stringSet(ctx, []string{"10.0.0.2", "10.0.0.1"})
	proto, _ := stringSet(ctx, []string{"IPv6", "IPv4"})

	m := firewallAliasModel{
		Name:        types.StringValue("web"),
		Type:        types.StringValue("host"),
		Content:     content,
		Description: types.StringValue("Web servers"),
		Enabled:     types.BoolValue(true),
		Counters:    types.BoolValue(false),
		Proto:       proto,
		Categories:  emptyStringSet(),
	}

	got, diags := m.toAPI(ctx)
	if diags.HasError() {
		t.Fatal(diags)
	}

	want := aliasWrite{
		Enabled: "1", Name: "web", Type: "host", Content: "10.0.0.1\n10.0.0.2",
		Description: "Web servers", Counters: "0", Proto: "IPv4,IPv6", Categories: "",
	}
	if got != want {
		t.Errorf("toAPI = %+v, want %+v", got, want)
	}
}

func TestFirewallAliasModelFromAPI(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	raw := json.RawMessage(`{
		"enabled": "1", "name": "web", "description": "d", "counters": "",
		"type": {"host": {"value": "Host(s)", "selected": 1}, "port": {"value": "Port(s)", "selected": 0}},
		"content": {"10.0.0.1": {"value": "10.0.0.1", "selected": 1}, "other": {"value": "other", "selected": 0}},
		"proto": {"IPv4": {"value": "IPv4", "selected": 0}, "IPv6": {"value": "IPv6", "selected": 0}},
		"categories": {"": {"value": "", "selected": 1}}
	}`)

	var m firewallAliasModel
	if err := m.fromAPI(ctx, raw); err != nil {
		t.Fatal(err)
	}

	content, _ := sortedStrings(ctx, m.Content)
	categories, _ := sortedStrings(ctx, m.Categories)

	if m.Name.ValueString() != "web" || m.Type.ValueString() != "host" || !m.Enabled.ValueBool() || m.Counters.ValueBool() {
		t.Errorf("unexpected scalar values: %+v", m)
	}

	if !reflect.DeepEqual(content, []string{"10.0.0.1"}) || len(categories) != 0 || len(m.Proto.Elements()) != 0 {
		t.Errorf("unexpected sets: content=%v categories=%v proto=%v", content, categories, m.Proto)
	}

	// Unknown UUID: the alias controller still answers the other aliases.
	missing := json.RawMessage(`{"content": {"other": {"value": "other", "selected": 0}}}`)
	if err := m.fromAPI(ctx, missing); !errors.Is(err, errAliasNotFound) {
		t.Errorf("expected errAliasNotFound, got %v", err)
	}
}

// TestFirewallAliasResource runs the full resource lifecycle against the fake
// API. It needs a terraform (or OpenTofu) binary but no firewall.
func TestFirewallAliasResource(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	name := "tf_web"

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if n := fake.aliasCount(); n != 0 {
				return fmt.Errorf("%d alias(es) left after destroy", n)
			}

			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: fake.providerConfig() + testFirewallAliasConfig(name, `["10.0.0.2", "10.0.0.1"]`, "Web & <app>", true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("opnsense_firewall_alias.test", "id"),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "name", name),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "type", "host"),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "content.#", "2"),
					resource.TestCheckTypeSetElemAttr("opnsense_firewall_alias.test", "content.*", "10.0.0.1"),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "description", "Web & <app>"),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "enabled", "true"),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "counters", "false"),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "proto.#", "0"),
				),
			},
			{
				ResourceName:      "opnsense_firewall_alias.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				ResourceName:      "opnsense_firewall_alias.test",
				ImportState:       true,
				ImportStateId:     name,
				ImportStateVerify: true,
			},
			{
				Config: fake.providerConfig() + testFirewallAliasConfig(name+"_v2", `["10.0.0.3"]`, "", false),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "name", name+"_v2"),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "content.#", "1"),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "description", ""),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "enabled", "false"),
				),
			},
			{
				// Deleted outside Terraform: the next plan recreates it.
				PreConfig:          func() { fake.deleteAliasNamed(name + "_v2") },
				Config:             fake.providerConfig() + testFirewallAliasConfig(name+"_v2", `["10.0.0.3"]`, "", false),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})

	if fake.reconfigures == 0 {
		t.Error("reconfigure was never called")
	}
}

func TestFirewallAliasResourceValidation(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      fake.providerConfig() + testFirewallAliasConfig("1bad-name", `[]`, "", true),
				ExpectError: regexp.MustCompile(`alias\.name: The name\s+must start`),
			},
		},
	})
}

// TestAccFirewallAliasResource runs against the real OPNsense instance of the
// OPNSENSE_* variables (TF_ACC=1, make testacc): it creates and deletes an
// alias named tfacc_<random>.
func TestAccFirewallAliasResource(t *testing.T) {
	name := "tfacc_" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testFirewallAliasConfig(name, `["192.0.2.10", "192.0.2.11"]`, "Terraform acceptance test", true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("opnsense_firewall_alias.test", "id"),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "name", name),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "content.#", "2"),
				),
			},
			{
				ResourceName:      "opnsense_firewall_alias.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				ResourceName:      "opnsense_firewall_alias.test",
				ImportState:       true,
				ImportStateId:     name,
				ImportStateVerify: true,
			},
			{
				Config: testFirewallAliasConfig(name, `["192.0.2.12"]`, "Terraform acceptance test & update", false),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "content.#", "1"),
					resource.TestCheckResourceAttr("opnsense_firewall_alias.test", "enabled", "false"),
				),
			},
		},
	})
}

func testFirewallAliasConfig(name, content, description string, enabled bool) string {
	return fmt.Sprintf(`
resource "opnsense_firewall_alias" "test" {
  name        = %q
  type        = "host"
  content     = %s
  description = %q
  enabled     = %t
}
`, name, content, description, enabled)
}

// testAccPreCheck fails acceptance tests early when the OPNSENSE_*
// connection variables are missing.
func testAccPreCheck(t *testing.T) {
	t.Helper()

	for _, name := range []string{EnvURI, EnvAPIKey, EnvAPISecret} {
		if os.Getenv(name) == "" {
			t.Fatalf("%s must be set for acceptance tests", name)
		}
	}
}
