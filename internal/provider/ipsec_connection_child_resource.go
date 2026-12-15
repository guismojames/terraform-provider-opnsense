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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// ipsecChildEndpoints are the child commands of ipsec/connections.
var ipsecChildEndpoints = ipsecEndpoints("Child", "child", "IPsec child")

var (
	_ resource.Resource                = &ipsecConnectionChildResource{}
	_ resource.ResourceWithConfigure   = &ipsecConnectionChildResource{}
	_ resource.ResourceWithImportState = &ipsecConnectionChildResource{}
)

// NewIPsecConnectionChildResource returns the opnsense_ipsec_connection_child resource.
func NewIPsecConnectionChildResource() resource.Resource {
	return &ipsecConnectionChildResource{
		core: ruleCore[ipsecChildModel, *ipsecChildModel]{ep: ipsecChildEndpoints},
	}
}

type ipsecConnectionChildResource struct {
	core ruleCore[ipsecChildModel, *ipsecChildModel]
}

type ipsecChildModel struct {
	ID             types.String `tfsdk:"id"`
	Connection     types.String `tfsdk:"connection_id"`
	Description    types.String `tfsdk:"description"`
	Enabled        types.Bool   `tfsdk:"enabled"`
	Mode           types.String `tfsdk:"mode"`
	LocalNetworks  types.Set    `tfsdk:"local_networks"`
	RemoteNetworks types.Set    `tfsdk:"remote_networks"`
	ESPProposals   types.Set    `tfsdk:"esp_proposals"`
	SHA256_96      types.Bool   `tfsdk:"sha256_96"`
	StartAction    types.String `tfsdk:"start_action"`
	CloseAction    types.String `tfsdk:"close_action"`
	DPDAction      types.String `tfsdk:"dpd_action"`
	Policies       types.Bool   `tfsdk:"policies"`
	ReqID          types.Int64  `tfsdk:"reqid"`
	RekeyTime      types.Int64  `tfsdk:"rekey_time"`
	ReplayWindow   types.Int64  `tfsdk:"replay_window"`
}

// ipsecChildWrite is the body sent to addChild and setChild.
type ipsecChildWrite struct {
	Connection   string `json:"connection"`
	Description  string `json:"description"`
	Enabled      string `json:"enabled"`
	Mode         string `json:"mode"`
	LocalTS      string `json:"local_ts"`
	RemoteTS     string `json:"remote_ts"`
	ESPProposals string `json:"esp_proposals"`
	SHA256_96    string `json:"sha256_96"`
	StartAction  string `json:"start_action"`
	CloseAction  string `json:"close_action"`
	DPDAction    string `json:"dpd_action"`
	Policies     string `json:"policies"`
	ReqID        string `json:"reqid"`
	RekeyTime    string `json:"rekey_time"`
	ReplayWindow string `json:"replay_window"`
}

// ipsecChildRead is the getChild answer.
type ipsecChildRead struct {
	Connection   json.RawMessage `json:"connection"`
	Description  string          `json:"description"`
	Enabled      string          `json:"enabled"`
	Mode         json.RawMessage `json:"mode"`
	LocalTS      json.RawMessage `json:"local_ts"`
	RemoteTS     json.RawMessage `json:"remote_ts"`
	ESPProposals json.RawMessage `json:"esp_proposals"`
	SHA256_96    string          `json:"sha256_96"`
	StartAction  json.RawMessage `json:"start_action"`
	CloseAction  json.RawMessage `json:"close_action"`
	DPDAction    json.RawMessage `json:"dpd_action"`
	Policies     string          `json:"policies"`
	ReqID        string          `json:"reqid"`
	RekeyTime    string          `json:"rekey_time"`
	ReplayWindow string          `json:"replay_window"`
}

func (m *ipsecChildModel) getID() types.String   { return m.ID }
func (m *ipsecChildModel) setID(id types.String) { m.ID = id }

func (r *ipsecConnectionChildResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ipsec_connection_child"
}

func (r *ipsecConnectionChildResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a child of an IPsec connection (**VPN > IPsec > Connections**, API " +
			"`ipsec/connections` `Child`; tested on OPNsense 26.7): the ESP (phase 2) security association " +
			"carrying the traffic between local and remote networks.\n\n" +
			"Changes are applied after each create, update and delete (`ipsec/service/reconfigure`).",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("child"),
			"connection_id": schema.StringAttribute{
				MarkdownDescription: "UUID of the connection (`opnsense_ipsec_connection`).",
				Required:            true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Description of the child. Defaults to an empty string.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the child is enabled. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"mode": schema.StringAttribute{
				MarkdownDescription: "IPsec mode: `tunnel`, `transport`, `pass` or `drop`. Defaults to `tunnel`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("tunnel"),
			},
			"local_networks": emptySetAttribute("Local traffic selectors: networks in CIDR notation or " +
				"addresses. Empty for the local address."),
			"remote_networks": emptySetAttribute("Remote traffic selectors: networks in CIDR notation or " +
				"addresses. Empty for the remote address."),
			"esp_proposals": schema.SetAttribute{
				MarkdownDescription: "ESP proposals, for example `aes256gcm16-modp2048`, or `default` for the " +
					"strongSwan defaults. Defaults to `[\"default\"]`.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(stringSetOf("default")),
			},
			"sha256_96": schema.BoolAttribute{
				MarkdownDescription: "Whether to use the non-standard 96-bit truncation of HMAC-SHA256, for " +
					"peers that need it. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"start_action": schema.StringAttribute{
				MarkdownDescription: "Action after loading the configuration: `none`, `trap|start`, `route`, " +
					"`start` or `trap`. Defaults to `start`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("start"),
			},
			"close_action": schema.StringAttribute{
				MarkdownDescription: "Action when the peer closes the child: `none`, `trap` or `start`. " +
					"Defaults to `none`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("none"),
			},
			"dpd_action": schema.StringAttribute{
				MarkdownDescription: "Action when dead peer detection times out: `clear`, `trap` or `start`. " +
					"Defaults to `clear`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("clear"),
			},
			"policies": schema.BoolAttribute{
				MarkdownDescription: "Whether to install IPsec policies; `false` for route-based (VTI) " +
					"tunnels. Defaults to `true`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"reqid": schema.Int64Attribute{
				MarkdownDescription: "Request ID, from 1 to 65535, linking the child to a virtual tunnel " +
					"interface (VTI). When null, strongSwan assigns one.",
				Optional: true,
			},
			"rekey_time": schema.Int64Attribute{
				MarkdownDescription: "Seconds between rekeyings of the child. Defaults to `3600`.",
				Optional:            true,
				Computed:            true,
				Default:             int64default.StaticInt64(3600),
			},
			"replay_window": optionalInt("IPsec replay window, from 0 to 32 packets."),
		},
	}
}

func (r *ipsecConnectionChildResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

func (m *ipsecChildModel) toAPI(ctx context.Context) (any, diag.Diagnostics) {
	var diags diag.Diagnostics

	return ipsecChildWrite{
		Connection:   m.Connection.ValueString(),
		Description:  m.Description.ValueString(),
		Enabled:      apiBool(m.Enabled),
		Mode:         m.Mode.ValueString(),
		LocalTS:      joinSet(ctx, m.LocalNetworks, &diags),
		RemoteTS:     joinSet(ctx, m.RemoteNetworks, &diags),
		ESPProposals: joinSet(ctx, m.ESPProposals, &diags),
		SHA256_96:    apiBool(m.SHA256_96),
		StartAction:  m.StartAction.ValueString(),
		CloseAction:  m.CloseAction.ValueString(),
		DPDAction:    m.DPDAction.ValueString(),
		Policies:     apiBool(m.Policies),
		ReqID:        intToAPI(m.ReqID),
		RekeyTime:    intToAPI(m.RekeyTime),
		ReplayWindow: intToAPI(m.ReplayWindow),
	}, diags
}

func (m *ipsecChildModel) fromAPI(ctx context.Context, raw json.RawMessage) error {
	var item ipsecChildRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding IPsec child: %w", err)
	}

	var err error

	options := []struct {
		field string
		raw   json.RawMessage
		dest  *types.String
	}{
		{"connection", item.Connection, &m.Connection},
		{"mode", item.Mode, &m.Mode},
		{"start_action", item.StartAction, &m.StartAction},
		{"close_action", item.CloseAction, &m.CloseAction},
		{"dpd_action", item.DPDAction, &m.DPDAction},
	}

	for _, o := range options {
		if *o.dest, err = optionString(o.field, o.raw); err != nil {
			return err
		}
	}

	sets := []struct {
		field string
		raw   json.RawMessage
		dest  *types.Set
	}{
		{"local_ts", item.LocalTS, &m.LocalNetworks},
		{"remote_ts", item.RemoteTS, &m.RemoteNetworks},
		{"esp_proposals", item.ESPProposals, &m.ESPProposals},
	}

	for _, s := range sets {
		if *s.dest, err = optionSet(ctx, s.field, s.raw); err != nil {
			return err
		}
	}

	ints := []struct {
		field string
		value string
		dest  *types.Int64
	}{
		{"reqid", item.ReqID, &m.ReqID},
		{"rekey_time", item.RekeyTime, &m.RekeyTime},
		{"replay_window", item.ReplayWindow, &m.ReplayWindow},
	}

	for _, i := range ints {
		if *i.dest, err = intFromAPI(i.field, i.value); err != nil {
			return err
		}
	}

	m.Description = types.StringValue(item.Description)
	m.Enabled = boolFromAPI(item.Enabled)
	m.SHA256_96 = boolFromAPI(item.SHA256_96)
	m.Policies = boolFromAPI(item.Policies)

	return nil
}

func (r *ipsecConnectionChildResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *ipsecConnectionChildResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *ipsecConnectionChildResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *ipsecConnectionChildResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the child UUID.
func (r *ipsecConnectionChildResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
