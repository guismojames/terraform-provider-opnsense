// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/guismojames/terraform-provider-opnsense/internal/client"
)

// The os-net-snmp plugin (Services > Net-SNMP): netsnmp/general holds the
// settings, netsnmp/user the SNMPv3 users, netsnmp/service/reconfigure
// applies both (restarting snmpd). While the service is disabled, reconfigure
// reports "failed": netsnmp/service/status then answers "disabled".
const (
	netsnmpApplyPath  = "netsnmp/service/reconfigure"
	netsnmpStatusPath = "netsnmp/service/status"
	netsnmpGeneralID  = "general"
)

var (
	_ resource.Resource                = &netsnmpGeneralResource{}
	_ resource.ResourceWithConfigure   = &netsnmpGeneralResource{}
	_ resource.ResourceWithImportState = &netsnmpGeneralResource{}
)

// NewNetsnmpGeneralResource returns the opnsense_netsnmp_general resource.
func NewNetsnmpGeneralResource() resource.Resource {
	return &netsnmpGeneralResource{}
}

type netsnmpGeneralResource struct {
	client *client.Client
}

type netsnmpGeneralModel struct {
	ID               types.String `tfsdk:"id"`
	Enabled          types.Bool   `tfsdk:"enabled"`
	Community        types.String `tfsdk:"community"`
	Location         types.String `tfsdk:"location"`
	Contact          types.String `tfsdk:"contact"`
	Layer3Visibility types.Bool   `tfsdk:"layer3_visibility"`
	VersionOID       types.Bool   `tfsdk:"version_oid"`
	AgentX           types.Bool   `tfsdk:"agentx"`
	Observium        types.Bool   `tfsdk:"observium"`
	Listen           types.Set    `tfsdk:"listen"`
}

// netsnmpGeneralRead is the netsnmp/general/get answer; listen is an option list.
type netsnmpGeneralRead struct {
	Enabled         string          `json:"enabled"`
	Community       string          `json:"community"`
	SysLocation     string          `json:"syslocation"`
	SysContact      string          `json:"syscontact"`
	L3Visibility    string          `json:"l3visibility"`
	VersionOID      string          `json:"versionoid"`
	EnableAgentX    string          `json:"enableagentx"`
	EnableObservium string          `json:"enableobservium"`
	Listen          json.RawMessage `json:"listen"`
}

func (r *netsnmpGeneralResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_netsnmp_general"
}

func settingsBool(description string) schema.BoolAttribute {
	return schema.BoolAttribute{
		MarkdownDescription: description + " When not set, the current value is kept.",
		Optional:            true,
		Computed:            true,
		PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
	}
}

func settingsString(description string, sensitive bool) schema.StringAttribute {
	return schema.StringAttribute{
		MarkdownDescription: description + " When not set, the current value is kept.",
		Optional:            true,
		Computed:            true,
		Sensitive:           sensitive,
		PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
	}
}

func (r *netsnmpGeneralResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages the settings of the Net-SNMP service (**Services > Net-SNMP > General**, " +
			"API `netsnmp/general`, plugin `os-net-snmp`; tested on OPNsense 26.7). There is one such object " +
			"per firewall: declare this resource once.\n\n" +
			"Only the attributes set in the configuration are managed; the others keep their value on the " +
			"firewall. Destroying the resource only removes it from the Terraform state: the settings are " +
			"not changed. Changes are applied after each create and update (`netsnmp/service/reconfigure`), " +
			"which restarts snmpd: SNMP does not answer for a moment.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Always `general`.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"enabled":   settingsBool("Whether the SNMP service runs."),
			"community": settingsString("SNMPv1/v2c community; an empty string disables v1 and v2c.", true),
			"location":  settingsString("System location (`sysLocation`).", false),
			"contact":   settingsString("System contact (`sysContact`).", false),
			"layer3_visibility": settingsBool("Layer 3 visibility: also answer on the addresses of the " +
				"other interfaces."),
			"version_oid": settingsBool("Expose the OPNsense version in a dedicated OID."),
			"agentx":      settingsBool("Enable the AgentX sub-agent support."),
			"observium":   settingsBool("Enable the scripts used by Observium and LibreNMS."),
			"listen": schema.SetAttribute{
				MarkdownDescription: "Addresses snmpd listens on; empty for all. When not set, the current " +
					"value is kept.",
				ElementType:   types.StringType,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Set{setplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *netsnmpGeneralResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c, diags := clientFromProviderData(req.ProviderData)
	resp.Diagnostics.Append(diags...)
	r.client = c
}

// body returns the known values of the plan: the unknown ones (not set, no
// prior state) are left out, so OPNsense keeps them.
func (m *netsnmpGeneralModel) body(ctx context.Context) (map[string]string, diag.Diagnostics) {
	var diags diag.Diagnostics

	out := map[string]string{}
	bools := map[string]types.Bool{
		"enabled": m.Enabled, "l3visibility": m.Layer3Visibility, "versionoid": m.VersionOID,
		"enableagentx": m.AgentX, "enableobservium": m.Observium,
	}

	for field, v := range bools {
		if !v.IsUnknown() && !v.IsNull() {
			out[field] = apiBool(v)
		}
	}

	strs := map[string]types.String{"community": m.Community, "syslocation": m.Location, "syscontact": m.Contact}
	for field, v := range strs {
		if !v.IsUnknown() && !v.IsNull() {
			out[field] = v.ValueString()
		}
	}

	if !m.Listen.IsUnknown() && !m.Listen.IsNull() {
		out["listen"] = joinSet(ctx, m.Listen, &diags)
	}

	return out, diags
}

func (m *netsnmpGeneralModel) fromAPI(ctx context.Context, raw json.RawMessage) error {
	var item netsnmpGeneralRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding the SNMP settings: %w", err)
	}

	listen, err := optionSet(ctx, "listen", item.Listen)
	if err != nil {
		return err
	}

	m.ID = types.StringValue(netsnmpGeneralID)
	m.Enabled = boolFromAPI(item.Enabled)
	m.Community = types.StringValue(item.Community)
	m.Location = types.StringValue(item.SysLocation)
	m.Contact = types.StringValue(item.SysContact)
	m.Layer3Visibility = boolFromAPI(item.L3Visibility)
	m.VersionOID = boolFromAPI(item.VersionOID)
	m.AgentX = boolFromAPI(item.EnableAgentX)
	m.Observium = boolFromAPI(item.EnableObservium)
	m.Listen = listen

	return nil
}

func (r *netsnmpGeneralResource) read(ctx context.Context, m *netsnmpGeneralModel) error {
	raw, err := r.client.GetSettings(ctx, "netsnmp/general/get")
	if err != nil {
		return err
	}

	return m.fromAPI(ctx, raw)
}

// save sends the plan, reads the result back and applies it.
func (r *netsnmpGeneralResource) save(ctx context.Context, plan tfsdk.Plan, state *tfsdk.State, diags *diag.Diagnostics) {
	var m netsnmpGeneralModel

	diags.Append(plan.Get(ctx, &m)...)
	if diags.HasError() {
		return
	}

	body, d := m.body(ctx)
	diags.Append(d...)

	if diags.HasError() {
		return
	}

	if err := r.client.SetSettings(ctx, "netsnmp/general/set", "general", body); err != nil {
		diags.AddError("Unable to save the SNMP settings", err.Error())

		return
	}

	if err := r.read(ctx, &m); err != nil {
		diags.AddError("Unable to read the SNMP settings after saving them", err.Error())

		return
	}

	diags.Append(state.Set(ctx, &m)...)

	if err := r.client.ReconfigureService(ctx, netsnmpApplyPath, netsnmpStatusPath); err != nil {
		diags.AddError("The SNMP settings were saved but the change was not applied", err.Error())
	}
}

func (r *netsnmpGeneralResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.save(ctx, req.Plan, &resp.State, &resp.Diagnostics)
}

func (r *netsnmpGeneralResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m netsnmpGeneralModel

	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.read(ctx, &m); err != nil {
		resp.Diagnostics.AddError("Unable to read the SNMP settings", err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *netsnmpGeneralResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.save(ctx, req.Plan, &resp.State, &resp.Diagnostics)
}

// Delete only removes the settings from the state: they are not changed.
func (r *netsnmpGeneralResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

// ImportState accepts any ID: there is a single settings object.
func (r *netsnmpGeneralResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), netsnmpGeneralID)...)
}
