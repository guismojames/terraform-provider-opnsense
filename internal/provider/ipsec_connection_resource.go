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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// ipsecConnectionEndpoints are the connection commands of ipsec/connections.
var ipsecConnectionEndpoints = ipsecEndpoints("Connection", "connection", "IPsec connection")

// ipsecVersions maps the ike_version attribute to the API values.
var ipsecVersions = map[string]string{"any": "0", "ikev1": "1", "ikev2": "2"}

var (
	_ resource.Resource                = &ipsecConnectionResource{}
	_ resource.ResourceWithConfigure   = &ipsecConnectionResource{}
	_ resource.ResourceWithImportState = &ipsecConnectionResource{}
)

// NewIPsecConnectionResource returns the opnsense_ipsec_connection resource.
func NewIPsecConnectionResource() resource.Resource {
	return &ipsecConnectionResource{
		core: ruleCore[ipsecConnectionModel, *ipsecConnectionModel]{ep: ipsecConnectionEndpoints},
	}
}

type ipsecConnectionResource struct {
	core ruleCore[ipsecConnectionModel, *ipsecConnectionModel]
}

type ipsecConnectionModel struct {
	ID              types.String `tfsdk:"id"`
	Description     types.String `tfsdk:"description"`
	Enabled         types.Bool   `tfsdk:"enabled"`
	IKEVersion      types.String `tfsdk:"ike_version"`
	Proposals       types.Set    `tfsdk:"proposals"`
	Unique          types.String `tfsdk:"unique"`
	Aggressive      types.Bool   `tfsdk:"aggressive"`
	MOBIKE          types.Bool   `tfsdk:"mobike"`
	Encapsulation   types.Bool   `tfsdk:"encapsulation"`
	LocalAddresses  types.List   `tfsdk:"local_addresses"`
	LocalPort       types.String `tfsdk:"local_port"`
	RemoteAddresses types.List   `tfsdk:"remote_addresses"`
	RemotePort      types.String `tfsdk:"remote_port"`
	ReauthTime      types.Int64  `tfsdk:"reauth_time"`
	RekeyTime       types.Int64  `tfsdk:"rekey_time"`
	OverTime        types.Int64  `tfsdk:"over_time"`
	DPDDelay        types.Int64  `tfsdk:"dpd_delay"`
	DPDTimeout      types.Int64  `tfsdk:"dpd_timeout"`
	KeyingTries     types.Int64  `tfsdk:"keying_tries"`
	Pools           types.Set    `tfsdk:"pools"`
	SendCertRequest types.Bool   `tfsdk:"send_cert_request"`
	SendCert        types.String `tfsdk:"send_cert"`
}

// ipsecConnectionWrite is the body sent to addConnection and setConnection.
type ipsecConnectionWrite struct {
	Description string `json:"description"`
	Enabled     string `json:"enabled"`
	Version     string `json:"version"`
	Proposals   string `json:"proposals"`
	Unique      string `json:"unique"`
	Aggressive  string `json:"aggressive"`
	MOBIKE      string `json:"mobike"`
	Encap       string `json:"encap"`
	LocalAddrs  string `json:"local_addrs"`
	LocalPort   string `json:"local_port"`
	RemoteAddrs string `json:"remote_addrs"`
	RemotePort  string `json:"remote_port"`
	ReauthTime  string `json:"reauth_time"`
	RekeyTime   string `json:"rekey_time"`
	OverTime    string `json:"over_time"`
	DPDDelay    string `json:"dpd_delay"`
	DPDTimeout  string `json:"dpd_timeout"`
	KeyingTries string `json:"keyingtries"`
	Pools       string `json:"pools"`
	SendCertReq string `json:"send_certreq"`
	SendCert    string `json:"send_cert"`
}

// ipsecConnectionRead is the getConnection answer.
type ipsecConnectionRead struct {
	Description string          `json:"description"`
	Enabled     string          `json:"enabled"`
	Version     json.RawMessage `json:"version"`
	Proposals   json.RawMessage `json:"proposals"`
	Unique      json.RawMessage `json:"unique"`
	Aggressive  string          `json:"aggressive"`
	MOBIKE      string          `json:"mobike"`
	Encap       string          `json:"encap"`
	LocalAddrs  json.RawMessage `json:"local_addrs"`
	LocalPort   json.RawMessage `json:"local_port"`
	RemoteAddrs json.RawMessage `json:"remote_addrs"`
	RemotePort  json.RawMessage `json:"remote_port"`
	ReauthTime  string          `json:"reauth_time"`
	RekeyTime   string          `json:"rekey_time"`
	OverTime    string          `json:"over_time"`
	DPDDelay    string          `json:"dpd_delay"`
	DPDTimeout  string          `json:"dpd_timeout"`
	KeyingTries string          `json:"keyingtries"`
	Pools       json.RawMessage `json:"pools"`
	SendCertReq string          `json:"send_certreq"`
	SendCert    json.RawMessage `json:"send_cert"`
}

func (m *ipsecConnectionModel) getID() types.String   { return m.ID }
func (m *ipsecConnectionModel) setID(id types.String) { m.ID = id }

func (r *ipsecConnectionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ipsec_connection"
}

// optionalInt is an optional integer attribute, unset (strongSwan
// default) when null.
func optionalInt(description string) schema.Int64Attribute {
	return schema.Int64Attribute{
		MarkdownDescription: description + " When null, the strongSwan default applies.",
		Optional:            true,
	}
}

func (r *ipsecConnectionResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages an IPsec connection (**VPN > IPsec > Connections**, API " +
			"`ipsec/connections`; tested on OPNsense 26.7): the IKE (phase 1) part of a tunnel. Its " +
			"authentications and children are the `opnsense_ipsec_connection_local`, " +
			"`opnsense_ipsec_connection_remote` and `opnsense_ipsec_connection_child` resources; deleting " +
			"the connection on the firewall also deletes them.\n\n" +
			"Changes are applied after each create, update and delete (`ipsec/service/reconfigure`: " +
			"strongSwan reloads its configuration and keeps the established tunnels). Enabling the IPsec " +
			"service itself is not managed by this resource.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("connection"),
			"description": schema.StringAttribute{
				MarkdownDescription: "Description of the connection, also its name in the children and " +
					"authentication dialogs.",
				Required: true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the connection is enabled. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"ike_version": schema.StringAttribute{
				MarkdownDescription: "IKE version: `ikev1`, `ikev2` or `any` (both). Defaults to `any`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("any"),
			},
			"proposals": schema.SetAttribute{
				MarkdownDescription: "IKE proposals, for example `aes256gcm16-sha256-modp2048`, or `default` " +
					"for the strongSwan defaults. Defaults to `[\"default\"]`.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(stringSetOf("default")),
			},
			"unique": schema.StringAttribute{
				MarkdownDescription: "Connection uniqueness policy: `no`, `never`, `keep` or `replace`. " +
					"Defaults to `no`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("no"),
			},
			"aggressive": schema.BoolAttribute{
				MarkdownDescription: "Whether to use IKEv1 aggressive mode. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"mobike": schema.BoolAttribute{
				MarkdownDescription: "Whether to enable MOBIKE (IKEv2). Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"encapsulation": schema.BoolAttribute{
				MarkdownDescription: "Whether to force UDP encapsulation of ESP packets. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"local_addresses": schema.ListAttribute{
				MarkdownDescription: "Local addresses, networks or host names, in order; empty for any. " +
					"Defaults to an empty list.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(emptyStringList()),
			},
			"local_port": schema.StringAttribute{
				MarkdownDescription: "Local IKE port: an empty string for 500 or `4500` (NAT-T). " +
					"Defaults to an empty string.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"remote_addresses": schema.ListAttribute{
				MarkdownDescription: "Remote addresses, networks or host names, in order; empty for any " +
					"(responder only). Defaults to an empty list.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(emptyStringList()),
			},
			"remote_port": schema.StringAttribute{
				MarkdownDescription: "Remote IKE port: an empty string for 500 or `4500` (NAT-T). " +
					"Defaults to an empty string.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"reauth_time": optionalInt("Seconds between IKE reauthentications."),
			"rekey_time":  optionalInt("Seconds between IKE rekeyings."),
			"over_time":   optionalInt("Hard IKE SA lifetime, in seconds after the rekey or reauth time."),
			"dpd_delay":   optionalInt("Seconds between dead peer detection checks."),
			"dpd_timeout": optionalInt("Seconds without answer before the peer is declared dead (IKEv1)."),
			"keying_tries": optionalInt("Number of attempts to negotiate the connection, 0 for " +
				"forever."),
			"pools": schema.SetAttribute{
				MarkdownDescription: "UUIDs of the address pools of road-warrior clients, or `radius`. " +
					"Defaults to an empty set.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
			},
			"send_cert_request": schema.BoolAttribute{
				MarkdownDescription: "Whether to send certificate requests. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"send_cert": schema.StringAttribute{
				MarkdownDescription: "When to send the certificate: `ifasked`, `never`, `always`, or an " +
					"empty string for the default. Defaults to an empty string.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
		},
	}
}

func (r *ipsecConnectionResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

func (m *ipsecConnectionModel) toAPI(ctx context.Context) (any, diag.Diagnostics) {
	var diags diag.Diagnostics

	return ipsecConnectionWrite{
		Description: m.Description.ValueString(),
		Enabled:     apiBool(m.Enabled),
		Version:     ipsecVersions[m.IKEVersion.ValueString()],
		Proposals:   joinSet(ctx, m.Proposals, &diags),
		Unique:      m.Unique.ValueString(),
		Aggressive:  apiBool(m.Aggressive),
		MOBIKE:      apiBool(m.MOBIKE),
		Encap:       apiBool(m.Encapsulation),
		LocalAddrs:  joinList(ctx, m.LocalAddresses, &diags),
		LocalPort:   m.LocalPort.ValueString(),
		RemoteAddrs: joinList(ctx, m.RemoteAddresses, &diags),
		RemotePort:  m.RemotePort.ValueString(),
		ReauthTime:  intToAPI(m.ReauthTime),
		RekeyTime:   intToAPI(m.RekeyTime),
		OverTime:    intToAPI(m.OverTime),
		DPDDelay:    intToAPI(m.DPDDelay),
		DPDTimeout:  intToAPI(m.DPDTimeout),
		KeyingTries: intToAPI(m.KeyingTries),
		Pools:       joinSet(ctx, m.Pools, &diags),
		SendCertReq: apiBool(m.SendCertRequest),
		SendCert:    m.SendCert.ValueString(),
	}, diags
}

func (m *ipsecConnectionModel) fromAPI(ctx context.Context, raw json.RawMessage) error {
	var item ipsecConnectionRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding IPsec connection: %w", err)
	}

	version, err := optionString("version", item.Version)
	if err != nil {
		return err
	}

	m.IKEVersion = types.StringValue(version.ValueString())

	for name, value := range ipsecVersions {
		if value == version.ValueString() {
			m.IKEVersion = types.StringValue(name)
		}
	}

	if m.Proposals, err = optionSet(ctx, "proposals", item.Proposals); err != nil {
		return err
	}

	if m.Unique, err = optionString("unique", item.Unique); err != nil {
		return err
	}

	if m.LocalAddresses, err = optionListValue(ctx, "local_addrs", item.LocalAddrs); err != nil {
		return err
	}

	if m.RemoteAddresses, err = optionListValue(ctx, "remote_addrs", item.RemoteAddrs); err != nil {
		return err
	}

	if m.LocalPort, err = optionString("local_port", item.LocalPort); err != nil {
		return err
	}

	if m.RemotePort, err = optionString("remote_port", item.RemotePort); err != nil {
		return err
	}

	if m.Pools, err = optionSet(ctx, "pools", item.Pools); err != nil {
		return err
	}

	if m.SendCert, err = optionString("send_cert", item.SendCert); err != nil {
		return err
	}

	ints := []struct {
		field string
		value string
		dest  *types.Int64
	}{
		{"reauth_time", item.ReauthTime, &m.ReauthTime},
		{"rekey_time", item.RekeyTime, &m.RekeyTime},
		{"over_time", item.OverTime, &m.OverTime},
		{"dpd_delay", item.DPDDelay, &m.DPDDelay},
		{"dpd_timeout", item.DPDTimeout, &m.DPDTimeout},
		{"keyingtries", item.KeyingTries, &m.KeyingTries},
	}

	for _, i := range ints {
		if *i.dest, err = intFromAPI(i.field, i.value); err != nil {
			return err
		}
	}

	m.Description = types.StringValue(item.Description)
	m.Enabled = boolFromAPI(item.Enabled)
	m.Aggressive = boolFromAPI(item.Aggressive)
	m.MOBIKE = boolFromAPI(item.MOBIKE)
	m.Encapsulation = boolFromAPI(item.Encap)
	m.SendCertRequest = boolFromAPI(item.SendCertReq)

	return nil
}

func (r *ipsecConnectionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *ipsecConnectionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *ipsecConnectionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *ipsecConnectionResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the connection UUID.
func (r *ipsecConnectionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
