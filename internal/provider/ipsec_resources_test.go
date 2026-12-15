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

func TestIPsecConnectionModel(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	// Shape of a getConnection answer of OPNsense 26.7 (extra uuid and org_uuid keys included).
	raw := json.RawMessage(`{"enabled": "1", "description": "NAV", "uuid": "x", "org_uuid": "x",
		"proposals": {"default": {"value": "default", "selected": 0},
			"aes256gcm16-sha256-modp2048": {"value": "aes256gcm16-sha256-modp2048 [DH14]", "selected": 1}},
		"unique": {"no": {"value": "No (default)", "selected": 1}, "never": {"value": "Never", "selected": 0}},
		"aggressive": "0", "mobike": "1", "encap": "0", "send_certreq": "1",
		"version": {"0": {"value": "IKEv1+IKEv2", "selected": 0}, "2": {"value": "IKEv2", "selected": 1}},
		"local_addrs": {"": {"value": "", "selected": 1}},
		"remote_addrs": {"192.0.2.1": {"value": "192.0.2.1", "selected": 1},
			"192.0.2.2": {"value": "192.0.2.2", "selected": 1}},
		"local_port": {"": {"value": "500 (default)", "selected": 1}},
		"remote_port": {"4500": {"value": "4500 (NAT-T)", "selected": 1}},
		"reauth_time": "", "rekey_time": "28800", "over_time": "", "dpd_delay": "10", "dpd_timeout": "",
		"keyingtries": "", "pools": [], "send_cert": {"": {"value": "Default", "selected": 1}},
		"local_ts": "", "remote_ts": ""}`)

	var m ipsecConnectionModel
	if err := m.fromAPI(ctx, raw); err != nil {
		t.Fatal(err)
	}

	if m.IKEVersion.ValueString() != "ikev2" || len(m.Proposals.Elements()) != 1 || len(m.LocalAddresses.Elements()) != 0 ||
		len(m.RemoteAddresses.Elements()) != 2 || m.RemotePort.ValueString() != "4500" ||
		m.RekeyTime.ValueInt64() != 28800 || !m.ReauthTime.IsNull() || m.Unique.ValueString() != "no" {
		t.Errorf("unexpected values: %+v", m)
	}

	body, diags := m.toAPI(ctx)
	if diags.HasError() {
		t.Fatal(diags)
	}

	w, _ := body.(ipsecConnectionWrite)
	if w.Version != "2" || w.RemoteAddrs != "192.0.2.1,192.0.2.2" || w.LocalAddrs != "" || w.ReauthTime != "" ||
		w.RekeyTime != "28800" || w.Proposals != "aes256gcm16-sha256-modp2048" {
		t.Errorf("unexpected body: %+v", w)
	}
}

const ipsecTestConfig = `
resource "opnsense_ipsec_pre_shared_key" "test" {
  identity        = "site-a.example.com"
  remote_identity = %[1]q
  key             = "s3cr3t-%[2]s"
}

resource "opnsense_ipsec_connection" "test" {
  description      = "NAV %[2]s"
  enabled          = %[3]t
  ike_version      = "ikev2"
  proposals        = ["aes256gcm16-sha256-modp2048"]
  remote_addresses = ["192.0.2.1"]
  %[4]s
}

resource "opnsense_ipsec_connection_local" "test" {
  connection_id = opnsense_ipsec_connection.test.id
  identity   = opnsense_ipsec_pre_shared_key.test.identity
}

resource "opnsense_ipsec_connection_remote" "test" {
  connection_id = opnsense_ipsec_connection.test.id
  identity   = opnsense_ipsec_pre_shared_key.test.remote_identity
  %[5]s
}

resource "opnsense_ipsec_connection_child" "test" {
  connection_id   = opnsense_ipsec_connection.test.id
  description     = "NAV %[2]s"
  local_networks  = ["198.51.100.0/24"]
  remote_networks = ["203.0.113.0/24"]
  esp_proposals   = ["aes256gcm16-modp2048"]
  %[6]s
}
`

// TestIPsecResources runs the lifecycle of the five IPsec resources against the fake API.
func TestIPsecResources(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	config := func(tag string, enabled bool, connection, remote, child string) string {
		return fake.providerConfig() + fmt.Sprintf(ipsecTestConfig, "site-b.example.com", tag, enabled,
			connection, remote, child)
	}

	types := map[string]string{
		"opnsense_ipsec_pre_shared_key.test":    "Item",
		"opnsense_ipsec_connection.test":        "Connection",
		"opnsense_ipsec_connection_local.test":  "Local",
		"opnsense_ipsec_connection_remote.test": "Remote",
		"opnsense_ipsec_connection_child.test":  "Child",
	}

	steps := []resource.TestStep{{
		Config: config("one", false, "", "", ""),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("opnsense_ipsec_connection.test", "ike_version", "ikev2"),
			resource.TestCheckResourceAttr("opnsense_ipsec_connection.test", "unique", "no"),
			resource.TestCheckResourceAttr("opnsense_ipsec_connection.test", "mobike", "true"),
			resource.TestCheckResourceAttr("opnsense_ipsec_connection.test", "local_addresses.#", "0"),
			resource.TestCheckNoResourceAttr("opnsense_ipsec_connection.test", "rekey_time"),
			resource.TestCheckResourceAttr("opnsense_ipsec_connection_local.test", "auth", "psk"),
			resource.TestCheckResourceAttr("opnsense_ipsec_connection_local.test", "round", "0"),
			resource.TestCheckResourceAttr("opnsense_ipsec_connection_remote.test", "identity", "site-b.example.com"),
			resource.TestCheckResourceAttr("opnsense_ipsec_connection_child.test", "start_action", "start"),
			resource.TestCheckResourceAttr("opnsense_ipsec_connection_child.test", "rekey_time", "3600"),
			resource.TestCheckNoResourceAttr("opnsense_ipsec_connection_child.test", "reqid"),
			resource.TestCheckResourceAttr("opnsense_ipsec_pre_shared_key.test", "type", "PSK"),
			resource.TestCheckResourceAttrPair("opnsense_ipsec_connection_child.test", "connection_id",
				"opnsense_ipsec_connection.test", "id"),
		),
	}}

	for addr := range types {
		steps = append(steps, resource.TestStep{ResourceName: addr, ImportState: true, ImportStateVerify: true})
	}

	steps = append(steps,
		resource.TestStep{
			Config: config("two", true,
				`remote_port = "4500"
  rekey_time  = 28800
  dpd_delay   = 10`,
				`description = "peer"`,
				`start_action = "trap"
  reqid        = 10
  rekey_time   = 1800`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("opnsense_ipsec_connection.test", "enabled", "true"),
				resource.TestCheckResourceAttr("opnsense_ipsec_connection.test", "remote_port", "4500"),
				resource.TestCheckResourceAttr("opnsense_ipsec_connection.test", "rekey_time", "28800"),
				resource.TestCheckResourceAttr("opnsense_ipsec_connection_remote.test", "description", "peer"),
				resource.TestCheckResourceAttr("opnsense_ipsec_connection_child.test", "reqid", "10"),
				resource.TestCheckResourceAttr("opnsense_ipsec_connection_child.test", "start_action", "trap"),
				resource.TestCheckResourceAttr("opnsense_ipsec_pre_shared_key.test", "key", "s3cr3t-two"),
			),
		},
		resource.TestStep{
			Config:      config("two", true, "", `round = 11`, ""),
			ExpectError: regexp.MustCompile(`remote\.round:\s+Value\s+should\s+be\s+between\s+0\s+and\s+10`),
		},
	)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, object := range types {
				if n := fake.ipsecCount(object); n != 0 {
					return fmt.Errorf("%d IPsec %s item(s) left after destroy", n, object)
				}
			}

			return nil
		},
		Steps: steps,
	})

	if fake.ipsec.reconfigures == 0 {
		t.Error("ipsec/service/reconfigure was never called")
	}
}

// TestIPsecChildRemovedWithConnection checks that a child deleted on the
// firewall, as delConnection does, is planned for re-creation.
func TestIPsecChildRemovedWithConnection(t *testing.T) {
	skipWithoutTerraform(t)

	fake := newFakeOPNsense(t)
	config := fake.providerConfig() + fmt.Sprintf(ipsecTestConfig, "", "x", false, "", "", "")

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					fake.mu.Lock()
					defer fake.mu.Unlock()

					clear(fake.ipsec.children["Child"].rules)
				},
				Config:             config,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})

	if n := len(fake.ipsecItems("Connection")); n != 0 {
		t.Errorf("%d connection(s) left after destroy", n)
	}
}

// TestAccIPsecResources runs against the real OPNsense instance of the
// OPNSENSE_* variables (TF_ACC=1, make testacc). The connection, described
// tfacc_<random>, is created disabled (strongSwan does not load it), towards
// a documentation address (192.0.2.1, RFC 5737), with children between
// documentation networks and a pre-shared key for example.invalid
// identities: it cannot establish a tunnel. Applying reloads strongSwan,
// which keeps the established tunnels.
func TestAccIPsecResources(t *testing.T) {
	tag := "tfacc_" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	remote := tag + ".example.invalid"

	config := func(connection, child string) string {
		return fmt.Sprintf(ipsecTestConfig, remote, tag, false, connection, "", child)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config("", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("opnsense_ipsec_connection.test", "id"),
					resource.TestCheckResourceAttr("opnsense_ipsec_connection.test", "enabled", "false"),
					resource.TestCheckResourceAttr("opnsense_ipsec_connection_child.test", "local_networks.#", "1"),
					resource.TestCheckResourceAttr("opnsense_ipsec_pre_shared_key.test", "remote_identity", remote),
				),
			},
			{ResourceName: "opnsense_ipsec_connection.test", ImportState: true, ImportStateVerify: true},
			{ResourceName: "opnsense_ipsec_connection_local.test", ImportState: true, ImportStateVerify: true},
			{ResourceName: "opnsense_ipsec_connection_remote.test", ImportState: true, ImportStateVerify: true},
			{ResourceName: "opnsense_ipsec_connection_child.test", ImportState: true, ImportStateVerify: true},
			{ResourceName: "opnsense_ipsec_pre_shared_key.test", ImportState: true, ImportStateVerify: true},
			{
				Config: config(`rekey_time = 28800`, `start_action = "trap"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("opnsense_ipsec_connection.test", "rekey_time", "28800"),
					resource.TestCheckResourceAttr("opnsense_ipsec_connection_child.test", "start_action", "trap"),
				),
			},
		},
	})
}
