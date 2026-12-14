// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func testFirewallCategoryConfig(name, color string) string {
	return fmt.Sprintf(`
resource "opnsense_firewall_category" "test" {
  name  = %q
  color = %q
}
`, name, color)
}

// TestFirewallCategoryResource runs the full lifecycle against the fake API.
func TestFirewallCategoryResource(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	const addr = "opnsense_firewall_category.test"

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if n := fake.categoryCount(); n != 0 {
				return fmt.Errorf("%d categories left after destroy", n)
			}

			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: fake.providerConfig() + testFirewallCategoryConfig("TMP & <NAV>", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(addr, "id"),
					resource.TestCheckResourceAttr(addr, "name", "TMP & <NAV>"),
					resource.TestCheckResourceAttr(addr, "color", ""),
				),
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateId:     "TMP & <NAV>",
				ImportStateVerify: true,
			},
			{
				Config: fake.providerConfig() + testFirewallCategoryConfig("TMP-NAV", "1f77b4"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "name", "TMP-NAV"),
					resource.TestCheckResourceAttr(addr, "color", "1f77b4"),
				),
			},
		},
	})
}

func TestFirewallCategoryResourceValidation(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      fake.providerConfig() + testFirewallCategoryConfig("bad", "#123456"),
				ExpectError: regexp.MustCompile(`category\.color:\s+A\s+valid\s+color\s+code`),
			},
			{
				Config:        fake.providerConfig() + testFirewallCategoryConfig("bad", ""),
				ResourceName:  "opnsense_firewall_category.test",
				ImportState:   true,
				ImportStateId: "missing",
				ExpectError:   regexp.MustCompile(`no category is named "missing"`),
			},
		},
	})
}

// TestFirewallCategoryDataSource looks up an existing category and uses it
// in a filter rule.
func TestFirewallCategoryDataSource(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	id := fake.addCategory("TMP-NAV", "ff0000")

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fake.providerConfig() + `
data "opnsense_firewall_category" "nav" {
  name = "TMP-NAV"
}

resource "opnsense_firewall_filter_rule" "test" {
  description = "categorized"
  categories  = [data.opnsense_firewall_category.nav.id]
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.opnsense_firewall_category.nav", "id", id),
					resource.TestCheckResourceAttr("data.opnsense_firewall_category.nav", "color", "ff0000"),
					resource.TestCheckTypeSetElemAttr("opnsense_firewall_filter_rule.test", "categories.*", id),
				),
			},
			{
				Config:      fake.providerConfig() + `data "opnsense_firewall_category" "x" { name = "nope" }`,
				ExpectError: regexp.MustCompile(`no category is named "nope"`),
			},
		},
	})
}

// TestAccFirewallCategoryResource runs against the real OPNsense instance of
// the OPNSENSE_* variables (TF_ACC=1, make testacc): it creates, renames and
// deletes a category named tfacc_<random>, used by nothing.
func TestAccFirewallCategoryResource(t *testing.T) {
	name := "tfacc_" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	const addr = "opnsense_firewall_category.test"

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testFirewallCategoryConfig(name, ""),
				Check:  resource.TestCheckResourceAttrSet(addr, "id"),
			},
			{
				ResourceName:      addr,
				ImportState:       true,
				ImportStateId:     name,
				ImportStateVerify: true,
			},
			{
				Config: testFirewallCategoryConfig(name+"_v2", "1f77b4") + fmt.Sprintf(`
data "opnsense_firewall_category" "test" {
  name = %q
  depends_on = [opnsense_firewall_category.test]
}
`, name+"_v2"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "color", "1f77b4"),
					resource.TestCheckResourceAttrPair("data.opnsense_firewall_category.test", "id", addr, "id"),
				),
			},
		},
	})
}
