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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// sourceNATRuleEndpoints are the commands of the source NAT controller.
var sourceNATRuleEndpoints = ruleEndpoints{controller: "firewall/source_nat", label: "firewall source NAT rule"}

var (
	_ resource.Resource                = &firewallSourceNATRuleResource{}
	_ resource.ResourceWithConfigure   = &firewallSourceNATRuleResource{}
	_ resource.ResourceWithImportState = &firewallSourceNATRuleResource{}
)

// NewFirewallSourceNATRuleResource returns the opnsense_firewall_source_nat_rule resource.
func NewFirewallSourceNATRuleResource() resource.Resource {
	return &firewallSourceNATRuleResource{
		core: ruleCore[firewallSourceNATRuleModel, *firewallSourceNATRuleModel]{ep: sourceNATRuleEndpoints},
	}
}

type firewallSourceNATRuleResource struct {
	core ruleCore[firewallSourceNATRuleModel, *firewallSourceNATRuleModel]
}

type firewallSourceNATRuleModel struct {
	ID              types.String `tfsdk:"id"`
	Sequence        types.Int64  `tfsdk:"sequence"`
	Description     types.String `tfsdk:"description"`
	Enabled         types.Bool   `tfsdk:"enabled"`
	NoNAT           types.Bool   `tfsdk:"no_nat"`
	Interface       types.String `tfsdk:"interface"`
	IPProtocol      types.String `tfsdk:"ip_protocol"`
	Protocol        types.String `tfsdk:"protocol"`
	SourceNet       types.String `tfsdk:"source_net"`
	SourceNot       types.Bool   `tfsdk:"source_not"`
	SourcePort      types.String `tfsdk:"source_port"`
	DestinationNet  types.String `tfsdk:"destination_net"`
	DestinationNot  types.Bool   `tfsdk:"destination_not"`
	DestinationPort types.String `tfsdk:"destination_port"`
	Target          types.String `tfsdk:"target"`
	TargetPort      types.String `tfsdk:"target_port"`
	Log             types.Bool   `tfsdk:"log"`
	Categories      types.Set    `tfsdk:"categories"`
}

// sourceNATWrite is the body sent to addRule and setRule. Only the managed
// fields are sent: setRule keeps the other fields unchanged.
type sourceNATWrite struct {
	Sequence        string `json:"sequence,omitempty"`
	Description     string `json:"description"`
	Enabled         string `json:"enabled"`
	NoNAT           string `json:"nonat"`
	Interface       string `json:"interface"`
	IPProtocol      string `json:"ipprotocol"`
	Protocol        string `json:"protocol"`
	SourceNet       string `json:"source_net"`
	SourceNot       string `json:"source_not"`
	SourcePort      string `json:"source_port"`
	DestinationNet  string `json:"destination_net"`
	DestinationNot  string `json:"destination_not"`
	DestinationPort string `json:"destination_port"`
	Target          string `json:"target"`
	TargetPort      string `json:"target_port"`
	Log             string `json:"log"`
	Categories      string `json:"categories"`
}

// sourceNATRead is the getRule answer.
type sourceNATRead struct {
	Sequence        *string         `json:"sequence"`
	Description     string          `json:"description"`
	Enabled         string          `json:"enabled"`
	NoNAT           string          `json:"nonat"`
	Interface       json.RawMessage `json:"interface"`
	IPProtocol      json.RawMessage `json:"ipprotocol"`
	Protocol        json.RawMessage `json:"protocol"`
	SourceNet       string          `json:"source_net"`
	SourceNot       string          `json:"source_not"`
	SourcePort      string          `json:"source_port"`
	DestinationNet  string          `json:"destination_net"`
	DestinationNot  string          `json:"destination_not"`
	DestinationPort string          `json:"destination_port"`
	Target          string          `json:"target"`
	TargetPort      string          `json:"target_port"`
	Log             string          `json:"log"`
	Categories      json.RawMessage `json:"categories"`
}

func (m *firewallSourceNATRuleModel) getID() types.String   { return m.ID }
func (m *firewallSourceNATRuleModel) setID(id types.String) { m.ID = id }

func (r *firewallSourceNATRuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_firewall_source_nat_rule"
}

func (r *firewallSourceNATRuleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages an outbound (source) NAT rule (**Firewall > NAT > Source NAT**, API " +
			"`firewall/source_nat`; tested on OPNsense 26.7).\n\n" +
			"Manual rules are only used when the outbound NAT mode is *Hybrid* or *Manual*; in *Automatic* " +
			"mode the firewall ignores them. Only the attributes below are managed: other rule options (pool " +
			"options, static port, tags...) keep the value set in the web interface. Changes are applied on the " +
			"firewall (filter reload) after each create, update and delete.",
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
			"no_nat": schema.BoolAttribute{
				MarkdownDescription: "Whether matching traffic is excluded from NAT (`no nat` rule). " +
					"Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"interface": schema.StringAttribute{
				MarkdownDescription: "Interface the traffic leaves by, by internal name (`wan`, `opt1`...).",
				Required:            true,
			},
			"ip_protocol": schema.StringAttribute{
				MarkdownDescription: "Address family: `inet` (IPv4) or `inet6` (IPv6). Defaults to `inet`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("inet"),
			},
			"protocol": schema.StringAttribute{
				MarkdownDescription: "Protocol, as named by OPNsense: `any`, `TCP`, `UDP`, `TCP/UDP`, `ICMP`... " +
					"Defaults to `any`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("any"),
			},
			"source_net": schema.StringAttribute{
				MarkdownDescription: "Source: `any`, an address, a CIDR network, an alias name, or an interface " +
					"network such as `lan`. Defaults to `any`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("any"),
			},
			"source_not": schema.BoolAttribute{
				MarkdownDescription: "Whether to invert the source match. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"source_port": schema.StringAttribute{
				MarkdownDescription: "Source port: a number, a service name, a range such as `8000-8080`, or a " +
					"port alias. Only used with TCP and UDP. Defaults to an empty string (any port).",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"destination_net": schema.StringAttribute{
				MarkdownDescription: "Destination, in the same format as `source_net`. Defaults to `any`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("any"),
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
			"target": schema.StringAttribute{
				MarkdownDescription: "Translation address: an address, a network, an alias name, or an " +
					"interface address such as `wanip`. Defaults to an empty string (the address of " +
					"`interface`).",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"target_port": schema.StringAttribute{
				MarkdownDescription: "Translation port or range. Defaults to an empty string (port kept or " +
					"randomized by the firewall).",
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

func (r *firewallSourceNATRuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

func (m *firewallSourceNATRuleModel) toAPI(ctx context.Context) (any, diag.Diagnostics) {
	body, diags := m.body(ctx)

	return body, diags
}

// body builds the typed addRule/setRule body.
func (m *firewallSourceNATRuleModel) body(ctx context.Context) (sourceNATWrite, diag.Diagnostics) {
	var diags diag.Diagnostics

	return sourceNATWrite{
		Sequence:        sequenceToAPI(m.Sequence),
		Description:     m.Description.ValueString(),
		Enabled:         apiBool(m.Enabled),
		NoNAT:           apiBool(m.NoNAT),
		Interface:       m.Interface.ValueString(),
		IPProtocol:      m.IPProtocol.ValueString(),
		Protocol:        m.Protocol.ValueString(),
		SourceNet:       m.SourceNet.ValueString(),
		SourceNot:       apiBool(m.SourceNot),
		SourcePort:      m.SourcePort.ValueString(),
		DestinationNet:  m.DestinationNet.ValueString(),
		DestinationNot:  apiBool(m.DestinationNot),
		DestinationPort: m.DestinationPort.ValueString(),
		Target:          m.Target.ValueString(),
		TargetPort:      m.TargetPort.ValueString(),
		Log:             apiBool(m.Log),
		Categories:      joinSet(ctx, m.Categories, &diags),
	}, diags
}

func (m *firewallSourceNATRuleModel) fromAPI(ctx context.Context, raw json.RawMessage) error {
	var item sourceNATRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding source NAT rule: %w", err)
	}

	if item.Sequence == nil {
		return errRuleNotFound
	}

	var err error

	if m.Sequence, err = sequenceFromAPI(*item.Sequence); err != nil {
		return err
	}

	if m.Interface, err = optionString("interface", item.Interface); err != nil {
		return err
	}

	if m.IPProtocol, err = optionString("ipprotocol", item.IPProtocol); err != nil {
		return err
	}

	if m.Protocol, err = optionString("protocol", item.Protocol); err != nil {
		return err
	}

	if m.Categories, err = optionSet(ctx, "categories", item.Categories); err != nil {
		return err
	}

	m.Description = types.StringValue(item.Description)
	m.Enabled = boolFromAPI(item.Enabled)
	m.NoNAT = boolFromAPI(item.NoNAT)
	m.SourceNet = types.StringValue(item.SourceNet)
	m.SourceNot = boolFromAPI(item.SourceNot)
	m.SourcePort = types.StringValue(item.SourcePort)
	m.DestinationNet = types.StringValue(item.DestinationNet)
	m.DestinationNot = boolFromAPI(item.DestinationNot)
	m.DestinationPort = types.StringValue(item.DestinationPort)
	m.Target = types.StringValue(item.Target)
	m.TargetPort = types.StringValue(item.TargetPort)
	m.Log = boolFromAPI(item.Log)

	return nil
}

func (r *firewallSourceNATRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *firewallSourceNATRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *firewallSourceNATRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *firewallSourceNATRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the rule UUID: rules have no unique name.
func (r *firewallSourceNATRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
