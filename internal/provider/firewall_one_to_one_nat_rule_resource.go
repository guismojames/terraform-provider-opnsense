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

// oneToOneNATRuleEndpoints are the commands of the one-to-one NAT controller.
var oneToOneNATRuleEndpoints = ruleEndpoints{controller: "firewall/one_to_one", label: "firewall one-to-one NAT rule"}

var (
	_ resource.Resource                = &firewallOneToOneNATRuleResource{}
	_ resource.ResourceWithConfigure   = &firewallOneToOneNATRuleResource{}
	_ resource.ResourceWithImportState = &firewallOneToOneNATRuleResource{}
)

// NewFirewallOneToOneNATRuleResource returns the
// opnsense_firewall_one_to_one_nat_rule resource.
func NewFirewallOneToOneNATRuleResource() resource.Resource {
	return &firewallOneToOneNATRuleResource{
		core: ruleCore[firewallOneToOneNATRuleModel, *firewallOneToOneNATRuleModel]{ep: oneToOneNATRuleEndpoints},
	}
}

type firewallOneToOneNATRuleResource struct {
	core ruleCore[firewallOneToOneNATRuleModel, *firewallOneToOneNATRuleModel]
}

type firewallOneToOneNATRuleModel struct {
	ID             types.String `tfsdk:"id"`
	Sequence       types.Int64  `tfsdk:"sequence"`
	Description    types.String `tfsdk:"description"`
	Enabled        types.Bool   `tfsdk:"enabled"`
	Interface      types.String `tfsdk:"interface"`
	Type           types.String `tfsdk:"type"`
	SourceNet      types.String `tfsdk:"source_net"`
	SourceNot      types.Bool   `tfsdk:"source_not"`
	DestinationNet types.String `tfsdk:"destination_net"`
	DestinationNot types.Bool   `tfsdk:"destination_not"`
	External       types.String `tfsdk:"external"`
	NATReflection  types.String `tfsdk:"nat_reflection"`
	Log            types.Bool   `tfsdk:"log"`
	Categories     types.Set    `tfsdk:"categories"`
}

// oneToOneNATWrite is the body sent to addRule and setRule.
type oneToOneNATWrite struct {
	Sequence       string `json:"sequence,omitempty"`
	Description    string `json:"description"`
	Enabled        string `json:"enabled"`
	Interface      string `json:"interface"`
	Type           string `json:"type"`
	SourceNet      string `json:"source_net"`
	SourceNot      string `json:"source_not"`
	DestinationNet string `json:"destination_net"`
	DestinationNot string `json:"destination_not"`
	External       string `json:"external"`
	NATReflection  string `json:"natreflection"`
	Log            string `json:"log"`
	Categories     string `json:"categories"`
}

// oneToOneNATRead is the getRule answer.
type oneToOneNATRead struct {
	Sequence       *string         `json:"sequence"`
	Description    string          `json:"description"`
	Enabled        string          `json:"enabled"`
	Interface      json.RawMessage `json:"interface"`
	Type           json.RawMessage `json:"type"`
	SourceNet      string          `json:"source_net"`
	SourceNot      string          `json:"source_not"`
	DestinationNet string          `json:"destination_net"`
	DestinationNot string          `json:"destination_not"`
	External       string          `json:"external"`
	NATReflection  json.RawMessage `json:"natreflection"`
	Log            string          `json:"log"`
	Categories     json.RawMessage `json:"categories"`
}

func (m *firewallOneToOneNATRuleModel) getID() types.String   { return m.ID }
func (m *firewallOneToOneNATRuleModel) setID(id types.String) { m.ID = id }

func (r *firewallOneToOneNATRuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_firewall_one_to_one_nat_rule"
}

func (r *firewallOneToOneNATRuleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a one-to-one NAT rule (**Firewall > NAT > One-to-One**, API " +
			"`firewall/one_to_one`; tested on OPNsense 26.7): maps an internal address or network to an " +
			"external one of the same size.\n\n" +
			"Changes are applied on the firewall (filter reload) after each create, update and delete.",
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
			"interface": schema.StringAttribute{
				MarkdownDescription: "Interface the mapping applies to, by internal name (`wan`, `opt1`, " +
					"`enc0` for IPsec...).",
				Required: true,
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "`binat` (bidirectional mapping) or `nat` (outbound only). Defaults to " +
					"`binat`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("binat"),
			},
			"source_net": schema.StringAttribute{
				MarkdownDescription: "Internal address or CIDR network to map, or an alias name.",
				Required:            true,
			},
			"source_not": schema.BoolAttribute{
				MarkdownDescription: "Whether to invert the source match. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"destination_net": schema.StringAttribute{
				MarkdownDescription: "Destination the mapping is limited to: `any`, an address, a CIDR network " +
					"or an alias name. Defaults to `any`.",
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
			"external": schema.StringAttribute{
				MarkdownDescription: "External address, or first address of the external network: a network " +
					"`source_net` maps to an external network of the same size.",
				Required: true,
			},
			"nat_reflection": schema.StringAttribute{
				MarkdownDescription: "NAT reflection: `enable`, `disable`, or an empty string for the system " +
					"default. Defaults to an empty string.",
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
				MarkdownDescription: "UUIDs of the firewall categories of the rule (see the " +
					"`opnsense_firewall_category` resource and data source). Defaults to an empty set.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
			},
		},
	}
}

func (r *firewallOneToOneNATRuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

func (m *firewallOneToOneNATRuleModel) toAPI(ctx context.Context) (any, diag.Diagnostics) {
	body, diags := m.body(ctx)

	return body, diags
}

// body builds the typed addRule/setRule body.
func (m *firewallOneToOneNATRuleModel) body(ctx context.Context) (oneToOneNATWrite, diag.Diagnostics) {
	var diags diag.Diagnostics

	return oneToOneNATWrite{
		Sequence:       sequenceToAPI(m.Sequence),
		Description:    m.Description.ValueString(),
		Enabled:        apiBool(m.Enabled),
		Interface:      m.Interface.ValueString(),
		Type:           m.Type.ValueString(),
		SourceNet:      m.SourceNet.ValueString(),
		SourceNot:      apiBool(m.SourceNot),
		DestinationNet: m.DestinationNet.ValueString(),
		DestinationNot: apiBool(m.DestinationNot),
		External:       m.External.ValueString(),
		NATReflection:  m.NATReflection.ValueString(),
		Log:            apiBool(m.Log),
		Categories:     joinSet(ctx, m.Categories, &diags),
	}, diags
}

func (m *firewallOneToOneNATRuleModel) fromAPI(ctx context.Context, raw json.RawMessage) error {
	var item oneToOneNATRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding one-to-one NAT rule: %w", err)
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

	if m.Type, err = optionString("type", item.Type); err != nil {
		return err
	}

	if m.NATReflection, err = optionString("natreflection", item.NATReflection); err != nil {
		return err
	}

	if m.Categories, err = optionSet(ctx, "categories", item.Categories); err != nil {
		return err
	}

	m.Description = types.StringValue(item.Description)
	m.Enabled = boolFromAPI(item.Enabled)
	m.SourceNet = types.StringValue(item.SourceNet)
	m.SourceNot = boolFromAPI(item.SourceNot)
	m.DestinationNet = types.StringValue(item.DestinationNet)
	m.DestinationNot = boolFromAPI(item.DestinationNot)
	m.External = types.StringValue(item.External)
	m.Log = boolFromAPI(item.Log)

	return nil
}

func (r *firewallOneToOneNATRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *firewallOneToOneNATRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *firewallOneToOneNATRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *firewallOneToOneNATRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the rule UUID: rules have no unique name.
func (r *firewallOneToOneNATRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
