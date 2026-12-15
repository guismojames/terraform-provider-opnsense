// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// netsnmpUserEndpoints are the commands of netsnmp/user: searchUser, getUser,
// addUser, setUser and delUser, items wrapped as {"user": {...}}.
var netsnmpUserEndpoints = ruleEndpoints{
	controller:  "netsnmp/user",
	label:       "SNMP user",
	object:      "User",
	key:         "user",
	applyPath:   netsnmpApplyPath,
	enabledPath: netsnmpStatusPath,
}

var (
	_ resource.Resource                = &netsnmpUserResource{}
	_ resource.ResourceWithConfigure   = &netsnmpUserResource{}
	_ resource.ResourceWithImportState = &netsnmpUserResource{}
)

// NewNetsnmpUserResource returns the opnsense_netsnmp_user resource.
func NewNetsnmpUserResource() resource.Resource {
	return &netsnmpUserResource{core: ruleCore[netsnmpUserModel, *netsnmpUserModel]{ep: netsnmpUserEndpoints}}
}

type netsnmpUserResource struct {
	core ruleCore[netsnmpUserModel, *netsnmpUserModel]
}

type netsnmpUserModel struct {
	ID            types.String `tfsdk:"id"`
	Username      types.String `tfsdk:"username"`
	Password      types.String `tfsdk:"password"`
	EncryptionKey types.String `tfsdk:"encryption_key"`
	ReadWrite     types.Bool   `tfsdk:"read_write"`
	Enabled       types.Bool   `tfsdk:"enabled"`
}

// netsnmpUser is the body of addUser and setUser, and the getUser answer.
type netsnmpUser struct {
	Enabled   string `json:"enabled"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	EncKey    string `json:"enckey"`
	ReadWrite string `json:"readwrite"`
}

func (m *netsnmpUserModel) getID() types.String   { return m.ID }
func (m *netsnmpUserModel) setID(id types.String) { m.ID = id }

func (r *netsnmpUserResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_netsnmp_user"
}

func (r *netsnmpUserResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	secret := func(what string) schema.StringAttribute {
		return schema.StringAttribute{
			MarkdownDescription: what + ": 8 to 64 characters among letters, digits and `._-!$%/()+#=`.",
			Required:            true,
			Sensitive:           true,
		}
	}

	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages an SNMPv3 user of the Net-SNMP service (**Services > Net-SNMP > Users**, " +
			"API `netsnmp/user`, plugin `os-net-snmp`; tested on OPNsense 26.7). The user authenticates with " +
			"SHA and encrypts with AES.\n\n" +
			"The password and the encryption key are stored in the Terraform state: protect the state " +
			"accordingly. Changes are applied after each create, update and delete " +
			"(`netsnmp/service/reconfigure`), which restarts snmpd: SNMP does not answer for a moment.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("SNMP user"),
			"username": schema.StringAttribute{
				MarkdownDescription: "User name: 1 to 64 letters, digits, `.`, `_` or `-`.",
				Required:            true,
			},
			"password":       secret("Authentication password"),
			"encryption_key": secret("Encryption key"),
			"read_write":     optionalBool("Allow SNMP writes. Defaults to `false` (read only).", false),
			"enabled":        optionalBool("Whether the user is enabled. Defaults to `true`.", true),
		},
	}
}

func (r *netsnmpUserResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

// toAPI implements ruleModel; building this body cannot fail.
func (m *netsnmpUserModel) toAPI(context.Context) (any, diag.Diagnostics) { //nolint:unparam // Interface method.
	return netsnmpUser{
		Enabled:   apiBool(m.Enabled),
		Username:  m.Username.ValueString(),
		Password:  m.Password.ValueString(),
		EncKey:    m.EncryptionKey.ValueString(),
		ReadWrite: apiBool(m.ReadWrite),
	}, nil
}

func (m *netsnmpUserModel) fromAPI(_ context.Context, raw json.RawMessage) error {
	var item netsnmpUser
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding SNMP user: %w", err)
	}

	m.Username = types.StringValue(item.Username)
	m.Password = types.StringValue(item.Password)
	m.EncryptionKey = types.StringValue(item.EncKey)
	m.ReadWrite = boolFromAPI(item.ReadWrite)
	m.Enabled = boolFromAPI(item.Enabled)

	return nil
}

func (r *netsnmpUserResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *netsnmpUserResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *netsnmpUserResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *netsnmpUserResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the SNMP user UUID.
func (r *netsnmpUserResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
