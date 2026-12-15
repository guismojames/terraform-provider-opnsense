// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/guismojames/terraform-provider-opnsense/internal/client"
)

func TestNetsnmpGeneralModel(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	// Shape of a netsnmp/general/get answer of OPNsense 26.7.
	raw := json.RawMessage(`{"enabled": "1", "community": "", "syslocation": "paris & co", "syscontact": "ops",
		"l3visibility": "0", "versionoid": "1", "enableagentx": "0", "enableobservium": "0",
		"listen": {"10.180.0.253": {"value": "10.180.0.253", "selected": 1}}}`)

	var m netsnmpGeneralModel
	if err := m.fromAPI(ctx, raw); err != nil {
		t.Fatal(err)
	}

	if !m.Enabled.ValueBool() || m.Location.ValueString() != "paris & co" || !m.VersionOID.ValueBool() ||
		len(m.Listen.Elements()) != 1 || m.ID.ValueString() != "general" {
		t.Errorf("unexpected values: %+v", m)
	}

	body, diags := m.body(ctx)
	if diags.HasError() {
		t.Fatal(diags)
	}

	if body["listen"] != "10.180.0.253" || body["enabled"] != "1" || body["syslocation"] != "paris & co" {
		t.Errorf("unexpected body: %v", body)
	}

	// Null values (not configured, no state yet) are not sent.
	var unknown netsnmpGeneralModel
	if b, _ := unknown.body(ctx); len(b) != 0 {
		t.Errorf("a model without known values should send nothing, got %v", b)
	}
}

const netsnmpTestConfig = `
resource "opnsense_netsnmp_general" "test" {
  location = %[1]q
  %[2]s
}

resource "opnsense_netsnmp_user" "test" {
  username       = %[3]q
  password       = %[4]q
  encryption_key = "Encr-Key-%[5]s"
  enabled        = false
}
`

// TestNetsnmpResources runs the lifecycle of the SNMP resources against the fake API.
func TestNetsnmpResources(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	// Settings made outside Terraform, which the resource must keep.
	fake.netsnmp.general["enabled"] = "1"
	fake.netsnmp.general["listen"] = "10.180.0.253"
	fake.netsnmp.general["syscontact"] = "ops"

	config := func(location, extra, password string) string {
		return fake.providerConfig() + fmt.Sprintf(netsnmpTestConfig, location, extra, "monitoring", password, "1")
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if n := len(fake.netsnmp.users.rules); n != 0 {
				return fmt.Errorf("%d SNMP user(s) left after destroy", n)
			}

			// Destroying the settings leaves them as they are.
			if fake.netsnmp.general["syslocation"] != "room 2" || fake.netsnmp.general["enabled"] != "1" {
				return fmt.Errorf("the SNMP settings changed on destroy: %v", fake.netsnmp.general)
			}

			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config("room 1", "", "Passw0rd-1"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_netsnmp_general.test", "id", "general"),
					resource.TestCheckResourceAttr("opnsense_netsnmp_general.test", "enabled", "true"),
					resource.TestCheckResourceAttr("opnsense_netsnmp_general.test", "contact", "ops"),
					resource.TestCheckTypeSetElemAttr("opnsense_netsnmp_general.test", "listen.*", "10.180.0.253"),
					resource.TestCheckResourceAttr("opnsense_netsnmp_user.test", "read_write", "false"),
					resource.TestCheckResourceAttr("opnsense_netsnmp_user.test", "enabled", "false"),
				),
			},
			{ResourceName: "opnsense_netsnmp_general.test", ImportState: true, ImportStateVerify: true},
			{ResourceName: "opnsense_netsnmp_user.test", ImportState: true, ImportStateVerify: true},
			{
				Config: config("room 2", `version_oid = true
  listen      = ["10.180.0.253", "127.0.0.1"]`, "Passw0rd-2"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_netsnmp_general.test", "location", "room 2"),
					resource.TestCheckResourceAttr("opnsense_netsnmp_general.test", "version_oid", "true"),
					resource.TestCheckResourceAttr("opnsense_netsnmp_general.test", "listen.#", "2"),
					resource.TestCheckResourceAttr("opnsense_netsnmp_user.test", "password", "Passw0rd-2"),
				),
			},
			{
				Config:      config("room 2", `community = "has space"`, "Passw0rd-2"),
				ExpectError: regexp.MustCompile(`general\.community:\s+Text\s+may\s+not\s+contain\s+spaces`),
			},
			{
				Config:      config("room 2", "", "short"),
				ExpectError: regexp.MustCompile(`user\.password:\s+Should\s+be\s+a\s+string\s+between\s+8\s+and\s+64`),
			},
		},
	})

	if fake.netsnmp.reconfigures == 0 {
		t.Error("netsnmp/service/reconfigure was never called")
	}
}

// testAccClient returns a client for the firewall of the OPNSENSE_* variables.
func testAccClient(t *testing.T) *client.Client {
	t.Helper()

	insecure, _ := strconv.ParseBool(os.Getenv(EnvInsecure))

	c, err := client.New(client.Config{
		URI: os.Getenv(EnvURI), APIKey: os.Getenv(EnvAPIKey), APISecret: os.Getenv(EnvAPISecret), Insecure: insecure,
	})
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// TestAccNetsnmpResources runs against the real OPNsense instance of the
// OPNSENSE_* variables (TF_ACC=1, make testacc); the os-net-snmp plugin must
// be installed. Only the system location is changed, then restored; the
// other settings (service, listen addresses, community) are not managed. The
// SNMPv3 user tfacc_<random> stays disabled, so snmpd does not load it. Each
// apply restarts snmpd: SNMP does not answer for a moment.
func TestAccNetsnmpResources(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("Acceptance tests skipped unless env 'TF_ACC' set")
	}

	testAccPreCheck(t)

	tag := "tfacc_" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	password := "Pw-" + acctest.RandStringFromCharSet(16, acctest.CharSetAlphaNum)
	apiClient := testAccClient(t)

	raw, err := apiClient.GetSettings(t.Context(), "netsnmp/general/get")
	if err != nil {
		t.Fatal(err)
	}

	var original netsnmpGeneralRead
	if err := json.Unmarshal(raw, &original); err != nil {
		t.Fatal(err)
	}

	// Safety net: restore the location if a step failed before the last one.
	t.Cleanup(func() {
		// t.Context() is canceled before the cleanup functions run.
		ctx := context.WithoutCancel(t.Context())
		raw, err := apiClient.GetSettings(ctx, "netsnmp/general/get")
		var now netsnmpGeneralRead

		if err == nil && json.Unmarshal(raw, &now) == nil && now.SysLocation != original.SysLocation {
			_ = apiClient.SetSettings(ctx, "netsnmp/general/set", "general",
				map[string]string{"syslocation": original.SysLocation})
			_ = apiClient.ReconfigureService(ctx, netsnmpApplyPath, netsnmpStatusPath)
		}
	})

	config := func(location string) string {
		return fmt.Sprintf(netsnmpTestConfig, location, "", tag, password, tag)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config(tag),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_netsnmp_general.test", "location", tag),
					resource.TestCheckResourceAttr("opnsense_netsnmp_general.test", "enabled",
						strconv.FormatBool(original.Enabled == "1")),
					resource.TestCheckResourceAttr("opnsense_netsnmp_user.test", "enabled", "false"),
				),
			},
			{ResourceName: "opnsense_netsnmp_general.test", ImportState: true, ImportStateVerify: true},
			{ResourceName: "opnsense_netsnmp_user.test", ImportState: true, ImportStateVerify: true},
			{
				Config: config(original.SysLocation),
				Check:  resource.TestCheckResourceAttr("opnsense_netsnmp_general.test", "location", original.SysLocation),
			},
		},
	})
}
