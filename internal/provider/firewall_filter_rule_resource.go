// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// filterRuleEndpoints are the commands of the firewall filter controller.
var filterRuleEndpoints = ruleEndpoints{controller: "firewall/filter", label: "firewall filter rule"}

var (
	_ resource.Resource                = &firewallFilterRuleResource{}
	_ resource.ResourceWithConfigure   = &firewallFilterRuleResource{}
	_ resource.ResourceWithImportState = &firewallFilterRuleResource{}
)

// NewFirewallFilterRuleResource returns the opnsense_firewall_filter_rule resource.
func NewFirewallFilterRuleResource() resource.Resource {
	return &firewallFilterRuleResource{core: ruleCore[firewallFilterRuleModel, *firewallFilterRuleModel]{ep: filterRuleEndpoints}}
}

type firewallFilterRuleResource struct {
	core ruleCore[firewallFilterRuleModel, *firewallFilterRuleModel]
}

type firewallFilterRuleModel struct {
	ID              types.String `tfsdk:"id"`
	Sequence        types.Int64  `tfsdk:"sequence"`
	Description     types.String `tfsdk:"description"`
	Enabled         types.Bool   `tfsdk:"enabled"`
	Action          types.String `tfsdk:"action"`
	Quick           types.Bool   `tfsdk:"quick"`
	Interface       types.Set    `tfsdk:"interface"`
	InterfaceNot    types.Bool   `tfsdk:"interface_not"`
	Direction       types.String `tfsdk:"direction"`
	IPProtocol      types.String `tfsdk:"ip_protocol"`
	Protocol        types.String `tfsdk:"protocol"`
	SourceNet       types.Set    `tfsdk:"source_net"`
	SourceNot       types.Bool   `tfsdk:"source_not"`
	SourcePort      types.String `tfsdk:"source_port"`
	DestinationNet  types.Set    `tfsdk:"destination_net"`
	DestinationNot  types.Bool   `tfsdk:"destination_not"`
	DestinationPort types.String `tfsdk:"destination_port"`
	Gateway         types.String `tfsdk:"gateway"`
	Log             types.Bool   `tfsdk:"log"`
	Categories      types.Set    `tfsdk:"categories"`
}

// ruleWrite is the body sent to addRule and setRule. Only the managed fields
// are sent: setRule keeps the other fields (advanced options set in the web
// interface) unchanged.
type ruleWrite struct {
	Sequence        string `json:"sequence,omitempty"`
	Description     string `json:"description"`
	Enabled         string `json:"enabled"`
	Action          string `json:"action"`
	Quick           string `json:"quick"`
	Interface       string `json:"interface"`
	InterfaceNot    string `json:"interfacenot"`
	Direction       string `json:"direction"`
	IPProtocol      string `json:"ipprotocol"`
	Protocol        string `json:"protocol"`
	SourceNet       string `json:"source_net"`
	SourceNot       string `json:"source_not"`
	SourcePort      string `json:"source_port"`
	DestinationNet  string `json:"destination_net"`
	DestinationNot  string `json:"destination_not"`
	DestinationPort string `json:"destination_port"`
	Gateway         string `json:"gateway"`
	Log             string `json:"log"`
	Categories      string `json:"categories"`
}

// ruleRead is the getRule answer. Option fields come as option lists;
// network fields as comma-separated strings.
type ruleRead struct {
	Sequence        *string         `json:"sequence"`
	Description     string          `json:"description"`
	Enabled         string          `json:"enabled"`
	Action          json.RawMessage `json:"action"`
	Quick           string          `json:"quick"`
	Interface       json.RawMessage `json:"interface"`
	InterfaceNot    string          `json:"interfacenot"`
	Direction       json.RawMessage `json:"direction"`
	IPProtocol      json.RawMessage `json:"ipprotocol"`
	Protocol        json.RawMessage `json:"protocol"`
	SourceNet       string          `json:"source_net"`
	SourceNot       string          `json:"source_not"`
	SourcePort      string          `json:"source_port"`
	DestinationNet  string          `json:"destination_net"`
	DestinationNot  string          `json:"destination_not"`
	DestinationPort string          `json:"destination_port"`
	Gateway         json.RawMessage `json:"gateway"`
	Log             string          `json:"log"`
	Categories      json.RawMessage `json:"categories"`
}

func (m *firewallFilterRuleModel) getID() types.String   { return m.ID }
func (m *firewallFilterRuleModel) setID(id types.String) { m.ID = id }

func (r *firewallFilterRuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_firewall_filter_rule"
}

func anyStringSet() types.Set {
	return types.SetValueMust(types.StringType, []attr.Value{types.StringValue("any")})
}

func (r *firewallFilterRuleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a firewall filter rule (**Firewall > Rules**, API `firewall/filter`; tested on " +
			"OPNsense 26.7). Rules of the legacy rule pages are not managed.\n\n" +
			"Only the attributes below are managed: other rule options (state tracking, traffic shaping, " +
			"advanced settings...) keep the value set in the web interface. Changes are applied on the " +
			"firewall (filter reload) after each create, update and delete.\n\n" +
			"~> A wrong rule can cut access to the firewall, including the API used by this provider. " +
			"Test new rules with `enabled = false` or on a lab first.",
		Attributes: map[string]schema.Attribute{
			"id":       ruleIDAttribute(),
			"sequence": ruleSequenceAttribute(),
			"description": schema.StringAttribute{
				MarkdownDescription: "Description of the rule. Defaults to an empty string.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the rule is enabled. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"action": schema.StringAttribute{
				MarkdownDescription: "Action of the rule: `pass`, `block`, `reject`, or `match` (only on OPNsense " +
					"releases that offer it). Defaults to `pass`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("pass"),
			},
			"quick": schema.BoolAttribute{
				MarkdownDescription: "Whether the first matching rule wins (`true`) or the last one (`false`). " +
					"Defaults to `true`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"interface": schema.SetAttribute{
				MarkdownDescription: "Interfaces the rule applies to, by internal name (`lan`, `wan`, `opt1`...) " +
					"or interface group. An empty set (all interfaces) or several interfaces make a floating rule. " +
					"Defaults to an empty set.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
			},
			"interface_not": schema.BoolAttribute{
				MarkdownDescription: "Whether to apply the rule to every interface except those of `interface`. " +
					"Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"direction": schema.StringAttribute{
				MarkdownDescription: "Traffic direction: `in`, `out` or `any`. Defaults to `in`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("in"),
			},
			"ip_protocol": schema.StringAttribute{
				MarkdownDescription: "Address family: `inet` (IPv4), `inet6` (IPv6) or `inet46` (both). " +
					"Defaults to `inet`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("inet"),
			},
			"protocol": schema.StringAttribute{
				MarkdownDescription: "Protocol, as named by OPNsense: `any`, `TCP`, `UDP`, `TCP/UDP`, `ICMP`, " +
					"`IPV6-ICMP`, `ESP`, `GRE`... Defaults to `any`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("any"),
			},
			"source_net": schema.SetAttribute{
				MarkdownDescription: "Sources: `any`, addresses, CIDR networks, alias names, or interface " +
					"networks and addresses such as `lan` and `wanip`. Defaults to `[\"any\"]`.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(anyStringSet()),
			},
			"source_not": schema.BoolAttribute{
				MarkdownDescription: "Whether to invert the source match. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"source_port": schema.StringAttribute{
				MarkdownDescription: "Source port: a number, a service name, a range such as `8000-8080`, or a port alias " +
					"for several ports. Only used with TCP and UDP. Defaults to an empty string (any port).",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"destination_net": schema.SetAttribute{
				MarkdownDescription: "Destinations, in the same format as `source_net`. Defaults to `[\"any\"]`.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(anyStringSet()),
			},
			"destination_not": schema.BoolAttribute{
				MarkdownDescription: "Whether to invert the destination match. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"destination_port": schema.StringAttribute{
				MarkdownDescription: "Destination port, in the same format as `source_port`. Defaults to an " +
					"empty string (any port).",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"gateway": schema.StringAttribute{
				MarkdownDescription: "Gateway or gateway group for policy-based routing, by name. Defaults to an " +
					"empty string (the routing table decides).",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"log": schema.BoolAttribute{
				MarkdownDescription: "Whether to log the packets matched by the rule. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"categories": schema.SetAttribute{
				MarkdownDescription: "UUIDs of the firewall categories of the rule. Defaults to an empty set.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(emptyStringSet()),
			},
		},
	}
}

func (r *firewallFilterRuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

// toAPI builds the addRule/setRule body from a plan. An unknown sequence is
// left out, so that the firewall picks the next free number.
func (m *firewallFilterRuleModel) toAPI(ctx context.Context) (any, diag.Diagnostics) {
	body, diags := m.body(ctx)

	return body, diags
}

// body builds the typed addRule/setRule body.
func (m *firewallFilterRuleModel) body(ctx context.Context) (ruleWrite, diag.Diagnostics) {
	var diags diag.Diagnostics

	join := func(set types.Set) string {
		values, d := sortedStrings(ctx, set)
		diags.Append(d...)

		return strings.Join(values, ",")
	}

	body := ruleWrite{
		Description:     m.Description.ValueString(),
		Enabled:         apiBool(m.Enabled),
		Action:          m.Action.ValueString(),
		Quick:           apiBool(m.Quick),
		Interface:       join(m.Interface),
		InterfaceNot:    apiBool(m.InterfaceNot),
		Direction:       m.Direction.ValueString(),
		IPProtocol:      m.IPProtocol.ValueString(),
		Protocol:        m.Protocol.ValueString(),
		SourceNet:       join(m.SourceNet),
		SourceNot:       apiBool(m.SourceNot),
		SourcePort:      m.SourcePort.ValueString(),
		DestinationNet:  join(m.DestinationNet),
		DestinationNot:  apiBool(m.DestinationNot),
		DestinationPort: m.DestinationPort.ValueString(),
		Gateway:         m.Gateway.ValueString(),
		Log:             apiBool(m.Log),
		Categories:      join(m.Categories),
	}

	if !m.Sequence.IsNull() && !m.Sequence.IsUnknown() {
		body.Sequence = strconv.FormatInt(m.Sequence.ValueInt64(), 10)
	}

	return body, diags
}

// fromAPI fills the model from a getRule answer.
func (m *firewallFilterRuleModel) fromAPI(ctx context.Context, raw json.RawMessage) error {
	var item ruleRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding filter rule: %w", err)
	}

	if item.Sequence == nil {
		return errRuleNotFound
	}

	sequence, err := strconv.ParseInt(*item.Sequence, 10, 64)
	if err != nil {
		return fmt.Errorf("filter rule sequence %q: %w", *item.Sequence, err)
	}

	single := func(field string, raw json.RawMessage) (types.String, error) {
		keys, err := selectedFromAPI(raw)
		if err != nil {
			return types.String{}, fmt.Errorf("filter rule %s: %w", field, err)
		}

		return types.StringValue(strings.Join(keys, ",")), nil
	}

	var diags diag.Diagnostics

	multi := func(field string, raw json.RawMessage) (types.Set, error) {
		keys, err := selectedFromAPI(raw)
		if err != nil {
			return types.Set{}, fmt.Errorf("filter rule %s: %w", field, err)
		}

		set, d := stringSet(ctx, keys)
		diags.Append(d...)

		return set, nil
	}

	nets := func(s string) types.Set {
		set, d := stringSet(ctx, splitComma(s))
		diags.Append(d...)

		return set
	}

	if m.Action, err = single("action", item.Action); err != nil {
		return err
	}

	if m.Direction, err = single("direction", item.Direction); err != nil {
		return err
	}

	if m.IPProtocol, err = single("ipprotocol", item.IPProtocol); err != nil {
		return err
	}

	if m.Protocol, err = single("protocol", item.Protocol); err != nil {
		return err
	}

	if m.Gateway, err = single("gateway", item.Gateway); err != nil {
		return err
	}

	if m.Interface, err = multi("interface", item.Interface); err != nil {
		return err
	}

	if m.Categories, err = multi("categories", item.Categories); err != nil {
		return err
	}

	m.Sequence = types.Int64Value(sequence)
	m.Description = types.StringValue(item.Description)
	m.Enabled = boolFromAPI(item.Enabled)
	m.Quick = boolFromAPI(item.Quick)
	m.InterfaceNot = boolFromAPI(item.InterfaceNot)
	m.SourceNet = nets(item.SourceNet)
	m.SourceNot = boolFromAPI(item.SourceNot)
	m.SourcePort = types.StringValue(item.SourcePort)
	m.DestinationNet = nets(item.DestinationNet)
	m.DestinationNot = boolFromAPI(item.DestinationNot)
	m.DestinationPort = types.StringValue(item.DestinationPort)
	m.Log = boolFromAPI(item.Log)

	if diags.HasError() {
		return fmt.Errorf("converting filter rule: %v", diags)
	}

	return nil
}

// splitComma splits a comma-separated list, returning nil for an empty string.
func splitComma(s string) []string {
	if s == "" {
		return nil
	}

	return strings.Split(s, ",")
}

func (r *firewallFilterRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *firewallFilterRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *firewallFilterRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *firewallFilterRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the rule UUID: rules have no unique name.
func (r *firewallFilterRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
