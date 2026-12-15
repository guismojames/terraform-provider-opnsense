// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Shared part of the local and remote authentications of an IPsec
// connection (Swanctl.xml locals.local and remotes.remote).

type ipsecAuthModel struct {
	ID           types.String `tfsdk:"id"`
	Connection   types.String `tfsdk:"connection_id"`
	Enabled      types.Bool   `tfsdk:"enabled"`
	Round        types.Int64  `tfsdk:"round"`
	Auth         types.String `tfsdk:"auth"`
	Identity     types.String `tfsdk:"identity"`
	EAPIdentity  types.String `tfsdk:"eap_identity"`
	Certificates types.Set    `tfsdk:"certificates"`
	PublicKeys   types.Set    `tfsdk:"public_keys"`
	Description  types.String `tfsdk:"description"`
}

// ipsecAuthWrite is the part of the addLocal/addRemote body common to both.
type ipsecAuthWrite struct {
	Connection  string `json:"connection"`
	Enabled     string `json:"enabled"`
	Round       string `json:"round"`
	Auth        string `json:"auth"`
	ID          string `json:"id"`
	EAPID       string `json:"eap_id"`
	Certs       string `json:"certs"`
	Pubkeys     string `json:"pubkeys"`
	Description string `json:"description"`
}

type ipsecAuthRead struct {
	Connection  json.RawMessage `json:"connection"`
	Enabled     string          `json:"enabled"`
	Round       string          `json:"round"`
	Auth        json.RawMessage `json:"auth"`
	ID          string          `json:"id"`
	EAPID       string          `json:"eap_id"`
	Certs       json.RawMessage `json:"certs"`
	Pubkeys     json.RawMessage `json:"pubkeys"`
	Description string          `json:"description"`
}

func (m *ipsecAuthModel) getID() types.String   { return m.ID }
func (m *ipsecAuthModel) setID(id types.String) { m.ID = id }

func (m *ipsecAuthModel) write(ctx context.Context, diags *diag.Diagnostics) ipsecAuthWrite {
	return ipsecAuthWrite{
		Connection:  m.Connection.ValueString(),
		Enabled:     apiBool(m.Enabled),
		Round:       intToAPI(m.Round),
		Auth:        m.Auth.ValueString(),
		ID:          m.Identity.ValueString(),
		EAPID:       m.EAPIdentity.ValueString(),
		Certs:       joinSet(ctx, m.Certificates, diags),
		Pubkeys:     joinSet(ctx, m.PublicKeys, diags),
		Description: m.Description.ValueString(),
	}
}

func (m *ipsecAuthModel) read(ctx context.Context, item ipsecAuthRead) error {
	var err error

	if m.Connection, err = optionString("connection", item.Connection); err != nil {
		return err
	}

	if m.Auth, err = optionString("auth", item.Auth); err != nil {
		return err
	}

	if m.Certificates, err = optionSet(ctx, "certs", item.Certs); err != nil {
		return err
	}

	if m.PublicKeys, err = optionSet(ctx, "pubkeys", item.Pubkeys); err != nil {
		return err
	}

	if m.Round, err = intFromAPI("round", item.Round); err != nil {
		return err
	}

	if m.Round.IsNull() {
		m.Round = types.Int64Value(0)
	}

	m.Enabled = boolFromAPI(item.Enabled)
	m.Identity = types.StringValue(item.ID)
	m.EAPIdentity = types.StringValue(item.EAPID)
	m.Description = types.StringValue(item.Description)

	return nil
}

// decodeAuth decodes a getLocal or getRemote answer into dest, which embeds
// ipsecAuthRead.
func decodeAuth(raw json.RawMessage, what string, dest any) error {
	if err := json.Unmarshal(raw, dest); err != nil {
		return fmt.Errorf("decoding IPsec %s authentication: %w", what, err)
	}

	return nil
}

func emptySetAttribute(description string) schema.SetAttribute {
	return schema.SetAttribute{
		MarkdownDescription: description + " Defaults to an empty set.",
		ElementType:         types.StringType,
		Optional:            true,
		Computed:            true,
		Default:             setdefault.StaticValue(emptyStringSet()),
	}
}

// ipsecAuthAttributes returns the schema attributes common to the local and
// remote authentications; side is "local" or "remote".
func ipsecAuthAttributes(side string) map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"id": idAttribute(side + " authentication"),
		"connection_id": schema.StringAttribute{
			MarkdownDescription: "UUID of the connection (`opnsense_ipsec_connection`).",
			Required:            true,
		},
		"enabled": schema.BoolAttribute{
			MarkdownDescription: "Whether the authentication is enabled. Defaults to `true`.",
			Optional:            true,
			Computed:            true,
			Default:             booldefault.StaticBool(true),
		},
		"round": schema.Int64Attribute{
			MarkdownDescription: "Authentication round, from 0 to 10, for multiple authentication rounds. " +
				"Defaults to `0`.",
			Optional: true,
			Computed: true,
			Default:  int64default.StaticInt64(0),
		},
		"auth": schema.StringAttribute{
			MarkdownDescription: "Authentication method: `psk` (pre-shared key), `pubkey`, `eap-tls`, " +
				"`eap-mschapv2`, `xauth-pam` or `eap-radius`. Defaults to `psk`.",
			Optional: true,
			Computed: true,
			Default:  stringdefault.StaticString("psk"),
		},
		"identity": schema.StringAttribute{
			MarkdownDescription: "IKE identity of the " + side + " side (an address, an FQDN, " +
				"`user@domain`...). An empty string uses the " + side + " address. Defaults to an empty " +
				"string.",
			Optional: true,
			Computed: true,
			Default:  stringdefault.StaticString(""),
		},
		"eap_identity": schema.StringAttribute{
			MarkdownDescription: "EAP identity, when it differs from `identity`. Defaults to an empty string.",
			Optional:            true,
			Computed:            true,
			Default:             stringdefault.StaticString(""),
		},
		"certificates": emptySetAttribute("Reference IDs of the certificates (System > Trust > " +
			"Certificates) used by `pubkey` and EAP-TLS authentication."),
		"public_keys": emptySetAttribute("UUIDs of the IPsec key pairs used by `pubkey` authentication."),
		"description": schema.StringAttribute{
			MarkdownDescription: "Description of the authentication. Defaults to an empty string.",
			Optional:            true,
			Computed:            true,
			Default:             stringdefault.StaticString(""),
		},
	}
}

func ipsecAuthSchemaDescription(side, object string) string {
	return "Manages the " + side + " authentication of an IPsec connection (**VPN > IPsec > Connections**, " +
		"API `ipsec/connections` `" + object + "`; tested on OPNsense 26.7): how the " + side + " side " +
		"proves its identity. With `psk`, the key is an `opnsense_ipsec_pre_shared_key`.\n\n" +
		"Changes are applied after each create, update and delete (`ipsec/service/reconfigure`)."
}
