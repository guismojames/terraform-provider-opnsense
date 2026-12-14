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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// destinationNATRuleEndpoints are the commands of the destination NAT
// (port forward) controller.
var destinationNATRuleEndpoints = ruleEndpoints{controller: "firewall/d_nat", label: "firewall destination NAT rule"}

var (
	_ resource.Resource                = &firewallDestinationNATRuleResource{}
	_ resource.ResourceWithConfigure   = &firewallDestinationNATRuleResource{}
	_ resource.ResourceWithImportState = &firewallDestinationNATRuleResource{}
)

// NewFirewallDestinationNATRuleResource returns the
// opnsense_firewall_destination_nat_rule resource.
func NewFirewallDestinationNATRuleResource() resource.Resource {
	return &firewallDestinationNATRuleResource{
		core: ruleCore[firewallDestinationNATRuleModel, *firewallDestinationNATRuleModel]{ep: destinationNATRuleEndpoints},
	}
}

type firewallDestinationNATRuleResource struct {
	core ruleCore[firewallDestinationNATRuleModel, *firewallDestinationNATRuleModel]
}

type firewallDestinationNATRuleModel struct {
	ID                    types.String `tfsdk:"id"`
	Sequence              types.Int64  `tfsdk:"sequence"`
	Description           types.String `tfsdk:"description"`
	Enabled               types.Bool   `tfsdk:"enabled"`
	NoRDR                 types.Bool   `tfsdk:"no_rdr"`
	Interface             types.Set    `tfsdk:"interface"`
	IPProtocol            types.String `tfsdk:"ip_protocol"`
	Protocol              types.String `tfsdk:"protocol"`
	SourceNet             types.String `tfsdk:"source_net"`
	SourceNot             types.Bool   `tfsdk:"source_not"`
	SourcePort            types.String `tfsdk:"source_port"`
	DestinationNet        types.String `tfsdk:"destination_net"`
	DestinationNot        types.Bool   `tfsdk:"destination_not"`
	DestinationPort       types.String `tfsdk:"destination_port"`
	Target                types.String `tfsdk:"target"`
	LocalPort             types.String `tfsdk:"local_port"`
	Log                   types.Bool   `tfsdk:"log"`
	NATReflection         types.String `tfsdk:"nat_reflection"`
	FilterRuleAssociation types.String `tfsdk:"filter_rule_association"`
}

// natEndpointWrite is the source or destination of a destination NAT rule.
type natEndpointWrite struct {
	Network string `json:"network"`
	Port    string `json:"port"`
	Not     string `json:"not"`
}

// destinationNATWrite is the body sent to addRule and setRule. Only the
// managed fields are sent: setRule keeps the other fields unchanged.
type destinationNATWrite struct {
	Sequence      string           `json:"sequence,omitempty"`
	Description   string           `json:"descr"`
	Disabled      string           `json:"disabled"`
	NoRDR         string           `json:"nordr"`
	Interface     string           `json:"interface"`
	IPProtocol    string           `json:"ipprotocol"`
	Protocol      string           `json:"protocol"`
	Source        natEndpointWrite `json:"source"`
	Destination   natEndpointWrite `json:"destination"`
	Target        string           `json:"target"`
	LocalPort     string           `json:"local-port"`
	Log           string           `json:"log"`
	NATReflection string           `json:"natreflection"`
	Pass          string           `json:"pass"`
}

// destinationNATRead is the getRule answer.
type destinationNATRead struct {
	Sequence      *string          `json:"sequence"`
	Description   string           `json:"descr"`
	Disabled      string           `json:"disabled"`
	NoRDR         string           `json:"nordr"`
	Interface     json.RawMessage  `json:"interface"`
	IPProtocol    json.RawMessage  `json:"ipprotocol"`
	Protocol      json.RawMessage  `json:"protocol"`
	Source        natEndpointWrite `json:"source"`
	Destination   natEndpointWrite `json:"destination"`
	Target        string           `json:"target"`
	LocalPort     string           `json:"local-port"`
	Log           string           `json:"log"`
	NATReflection json.RawMessage  `json:"natreflection"`
	Pass          json.RawMessage  `json:"pass"`
}

func (m *firewallDestinationNATRuleModel) getID() types.String   { return m.ID }
func (m *firewallDestinationNATRuleModel) setID(id types.String) { m.ID = id }

func (r *firewallDestinationNATRuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_firewall_destination_nat_rule"
}

func (r *firewallDestinationNATRuleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a destination NAT rule, also called port forward (**Firewall > NAT > " +
			"Destination NAT**, API `firewall/d_nat`; tested on OPNsense 26.7).\n\n" +
			"Only the attributes below are managed: other rule options (categories, pool options, tags...) keep " +
			"the value set in the web interface. Changes are applied on the firewall (filter reload) after each " +
			"create, update and delete.\n\n" +
			"~> A port forward exposes an internal host. With `filter_rule_association = \"\"` the traffic also " +
			"needs a filter rule that lets it in.",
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
			"no_rdr": schema.BoolAttribute{
				MarkdownDescription: "Whether matching traffic is excluded from redirection (`no rdr` rule); " +
					"`target` and `local_port` must then be empty. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"interface": schema.SetAttribute{
				MarkdownDescription: "Interfaces the traffic comes in by, by internal name (`wan`, `opt1`...).",
				ElementType:         types.StringType,
				Required:            true,
			},
			"ip_protocol": schema.StringAttribute{
				MarkdownDescription: "Address family: `any`, `inet` (IPv4), `inet6` (IPv6) or `inet46` " +
					"(both). Addresses in the rule must match it. Defaults to `any`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("any"),
			},
			"protocol": schema.StringAttribute{
				MarkdownDescription: "Protocol: `any`, `tcp`, `udp`, `tcp/udp`, `icmp`... (OPNsense stores it in " +
					"lower case). Ports require `tcp`, `udp` or `tcp/udp`. Defaults to `any`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("any"),
			},
			"source_net": schema.StringAttribute{
				MarkdownDescription: "Source: `any`, an address, a CIDR network, an alias name, or an interface " +
					"network or address such as `lan` and `wanip`. Defaults to `any`.",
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
					"port alias. Defaults to an empty string (any port).",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"destination_net": schema.StringAttribute{
				MarkdownDescription: "Original destination, in the same format as `source_net`, usually " +
					"`wanip`. Defaults to `any`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("any"),
			},
			"destination_not": schema.BoolAttribute{
				MarkdownDescription: "Whether to invert the destination match. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"destination_port": schema.StringAttribute{
				MarkdownDescription: "Original destination port, in the same format as `source_port`. Defaults " +
					"to an empty string (any port).",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"target": schema.StringAttribute{
				MarkdownDescription: "Internal address or alias the traffic is redirected to. Defaults to an " +
					"empty string (only valid with `no_rdr = true`).",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"local_port": schema.StringAttribute{
				MarkdownDescription: "Internal port (first port of a range) the traffic is redirected to. " +
					"Defaults to an empty string (port kept).",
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
			"nat_reflection": schema.StringAttribute{
				MarkdownDescription: "NAT reflection: `purenat` (enable), `disable`, or an empty string for the " +
					"system default. Defaults to an empty string.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"filter_rule_association": schema.StringAttribute{
				MarkdownDescription: "Filter rule for the redirected traffic: `pass` (an implicit pass rule), " +
					"`rule` (a registered filter rule), or an empty string (none: add a filter rule yourself). " +
					"Defaults to an empty string.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
		},
	}
}

func (r *firewallDestinationNATRuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

func (m *firewallDestinationNATRuleModel) toAPI(ctx context.Context) (any, diag.Diagnostics) {
	body, diags := m.body(ctx)

	return body, diags
}

// body builds the typed addRule/setRule body.
func (m *firewallDestinationNATRuleModel) body(ctx context.Context) (destinationNATWrite, diag.Diagnostics) {
	var diags diag.Diagnostics

	disabled := "1"
	if m.Enabled.ValueBool() {
		disabled = "0"
	}

	return destinationNATWrite{
		Sequence:   sequenceToAPI(m.Sequence),
		Disabled:   disabled,
		NoRDR:      apiBool(m.NoRDR),
		Interface:  joinSet(ctx, m.Interface, &diags),
		IPProtocol: anyToAPI(m.IPProtocol),
		Protocol:   anyToAPI(m.Protocol),
		Source: natEndpointWrite{
			Network: m.SourceNet.ValueString(), Port: m.SourcePort.ValueString(), Not: apiBool(m.SourceNot),
		},
		Destination: natEndpointWrite{
			Network: m.DestinationNet.ValueString(), Port: m.DestinationPort.ValueString(), Not: apiBool(m.DestinationNot),
		},
		Target:        m.Target.ValueString(),
		LocalPort:     m.LocalPort.ValueString(),
		Log:           apiBool(m.Log),
		NATReflection: m.NATReflection.ValueString(),
		Pass:          m.FilterRuleAssociation.ValueString(),
		Description:   m.Description.ValueString(),
	}, diags
}

func (m *firewallDestinationNATRuleModel) fromAPI(ctx context.Context, raw json.RawMessage) error {
	var item destinationNATRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding destination NAT rule: %w", err)
	}

	if item.Sequence == nil {
		return errRuleNotFound
	}

	var (
		err                  error
		ipProtocol, protocol types.String
	)

	if m.Sequence, err = sequenceFromAPI(*item.Sequence); err != nil {
		return err
	}

	if m.Interface, err = optionSet(ctx, "interface", item.Interface); err != nil {
		return err
	}

	if ipProtocol, err = optionString("ipprotocol", item.IPProtocol); err != nil {
		return err
	}

	if protocol, err = optionString("protocol", item.Protocol); err != nil {
		return err
	}

	if m.NATReflection, err = optionString("natreflection", item.NATReflection); err != nil {
		return err
	}

	if m.FilterRuleAssociation, err = optionString("pass", item.Pass); err != nil {
		return err
	}

	m.IPProtocol = anyFromAPI(ipProtocol)
	// OPNsense lower-cases the protocol: keep the case of the configuration.
	m.Protocol = keepCase(m.Protocol, anyFromAPI(protocol))
	m.Description = types.StringValue(item.Description)
	m.Enabled = types.BoolValue(item.Disabled != "1")
	m.NoRDR = boolFromAPI(item.NoRDR)
	m.SourceNet = types.StringValue(item.Source.Network)
	m.SourceNot = boolFromAPI(item.Source.Not)
	m.SourcePort = types.StringValue(item.Source.Port)
	m.DestinationNet = types.StringValue(item.Destination.Network)
	m.DestinationNot = boolFromAPI(item.Destination.Not)
	m.DestinationPort = types.StringValue(item.Destination.Port)
	m.Target = types.StringValue(item.Target)
	m.LocalPort = types.StringValue(item.LocalPort)
	m.Log = boolFromAPI(item.Log)

	return nil
}

func (r *firewallDestinationNATRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *firewallDestinationNATRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *firewallDestinationNATRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *firewallDestinationNATRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the rule UUID: rules have no unique name.
func (r *firewallDestinationNATRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
