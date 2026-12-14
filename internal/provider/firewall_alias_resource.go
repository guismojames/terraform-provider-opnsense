// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/guismojames/terraform-provider-opnsense/internal/client"
)

// API paths of the firewall alias controller.
const (
	aliasGet         = "firewall/alias/getItem"
	aliasAdd         = "firewall/alias/addItem"
	aliasSet         = "firewall/alias/setItem"
	aliasDel         = "firewall/alias/delItem"
	aliasGetUUID     = "firewall/alias/getAliasUUID"
	aliasReconfigure = "firewall/alias/reconfigure"
	aliasKey         = "alias"
)

// aliasTypes lists the alias types of the OPNsense model (Alias.xml).
var aliasTypes = []string{
	"host", "network", "port", "url", "urltable", "urljson", "geoip", "networkgroup",
	"mac", "asn", "dynipv6host", "authgroup", "internal", "external",
}

var (
	_ resource.Resource                = &firewallAliasResource{}
	_ resource.ResourceWithConfigure   = &firewallAliasResource{}
	_ resource.ResourceWithImportState = &firewallAliasResource{}
)

// NewFirewallAliasResource returns the opnsense_firewall_alias resource.
func NewFirewallAliasResource() resource.Resource {
	return &firewallAliasResource{}
}

type firewallAliasResource struct {
	client *client.Client
}

type firewallAliasModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Type        types.String `tfsdk:"type"`
	Content     types.Set    `tfsdk:"content"`
	Description types.String `tfsdk:"description"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	Counters    types.Bool   `tfsdk:"counters"`
	Proto       types.Set    `tfsdk:"proto"`
	Categories  types.Set    `tfsdk:"categories"`
}

// aliasWrite is the body sent to addItem and setItem. Every managed field is
// sent, so that an emptied attribute is cleared on the firewall.
type aliasWrite struct {
	Enabled     string `json:"enabled"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Content     string `json:"content"`
	Description string `json:"description"`
	Counters    string `json:"counters"`
	Proto       string `json:"proto"`
	Categories  string `json:"categories"`
}

// aliasRead is the getItem answer. Option fields come as option lists.
type aliasRead struct {
	Enabled     string          `json:"enabled"`
	Name        *string         `json:"name"`
	Type        json.RawMessage `json:"type"`
	Content     json.RawMessage `json:"content"`
	Description string          `json:"description"`
	Counters    string          `json:"counters"`
	Proto       json.RawMessage `json:"proto"`
	Categories  json.RawMessage `json:"categories"`
}

func (r *firewallAliasResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_firewall_alias"
}

func emptyStringSet() types.Set {
	return types.SetValueMust(types.StringType, []attr.Value{})
}

func (r *firewallAliasResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a firewall alias (**Firewall > Aliases**): a named list of hosts, " +
			"networks, ports, URLs... usable in firewall and NAT rules.\n\n" +
			"Changes are applied on the firewall (alias reconfigure) after each create, update and delete.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "UUID of the alias.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Name of the alias: starts with a letter or a single underscore, less than 32 " +
					"characters, letters, digits and underscores only. Renaming updates the rules using the alias.",
				Required: true,
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "Type of the alias, one of `" + strings.Join(aliasTypes, "`, `") + "`.",
				Required:            true,
			},
			"content": schema.SetAttribute{
				MarkdownDescription: "Entries of the alias; their format depends on `type`: addresses or host names " +
					"(`host`), CIDR networks (`network`), ports or ranges such as `8000:8080` (`port`), URLs, " +
					"country codes (`geoip`), other alias names (`networkgroup`)... Defaults to an empty set.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Description of the alias. Defaults to an empty string.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the alias is enabled. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"counters": schema.BoolAttribute{
				MarkdownDescription: "Whether to collect statistics (packet and byte counters) for the alias. " +
					"Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"proto": schema.SetAttribute{
				MarkdownDescription: "Address families of the alias, among `IPv4` and `IPv6`; used by the `geoip` " +
					"and `asn` types. Defaults to an empty set.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
			},
			"categories": schema.SetAttribute{
				MarkdownDescription: "UUIDs of the firewall categories of the alias. Defaults to an empty set.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(emptyStringSet()),
			},
		},
	}
}

func (r *firewallAliasResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c, diags := clientFromProviderData(req.ProviderData)
	resp.Diagnostics.Append(diags...)
	r.client = c
}

// toAPI builds the addItem/setItem body from a plan.
func (m *firewallAliasModel) toAPI(ctx context.Context) (aliasWrite, diag.Diagnostics) {
	var diags diag.Diagnostics

	content, d := sortedStrings(ctx, m.Content)
	diags.Append(d...)
	proto, d := sortedStrings(ctx, m.Proto)
	diags.Append(d...)
	categories, d := sortedStrings(ctx, m.Categories)
	diags.Append(d...)

	return aliasWrite{
		Enabled:     apiBool(m.Enabled),
		Name:        m.Name.ValueString(),
		Type:        m.Type.ValueString(),
		Content:     strings.Join(content, "\n"),
		Description: m.Description.ValueString(),
		Counters:    apiBool(m.Counters),
		Proto:       strings.Join(proto, ","),
		Categories:  strings.Join(categories, ","),
	}, diags
}

// errAliasNotFound is returned by fromAPI when getItem did not return an alias.
var errAliasNotFound = errors.New("alias not found")

// fromAPI fills the model from a getItem answer. getItem never answers an
// empty object for an unknown UUID on this controller: it always lists the
// other aliases as unselected "content" options. An alias without "name" is
// therefore treated as missing.
func (m *firewallAliasModel) fromAPI(ctx context.Context, raw json.RawMessage) error {
	var item aliasRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding alias: %w", err)
	}

	if item.Name == nil {
		return errAliasNotFound
	}

	aliasType, err := selectedFromAPI(item.Type)
	if err != nil {
		return fmt.Errorf("alias type: %w", err)
	}

	content, err := selectedFromAPI(item.Content)
	if err != nil {
		return fmt.Errorf("alias content: %w", err)
	}

	proto, err := selectedFromAPI(item.Proto)
	if err != nil {
		return fmt.Errorf("alias proto: %w", err)
	}

	categories, err := selectedFromAPI(item.Categories)
	if err != nil {
		return fmt.Errorf("alias categories: %w", err)
	}

	m.Name = types.StringValue(*item.Name)
	m.Type = types.StringValue(strings.Join(aliasType, ","))
	m.Description = types.StringValue(item.Description)
	m.Enabled = boolFromAPI(item.Enabled)
	m.Counters = boolFromAPI(item.Counters)

	var diags diag.Diagnostics

	var d diag.Diagnostics
	m.Content, d = stringSet(ctx, content)
	diags.Append(d...)
	m.Proto, d = stringSet(ctx, proto)
	diags.Append(d...)
	m.Categories, d = stringSet(ctx, categories)
	diags.Append(d...)

	if diags.HasError() {
		return fmt.Errorf("converting alias: %v", diags)
	}

	return nil
}

// read fetches the alias m.ID into m. It returns errAliasNotFound when the
// alias does not exist.
func (r *firewallAliasResource) read(ctx context.Context, m *firewallAliasModel) error {
	raw, err := r.client.GetItem(ctx, aliasGet, m.ID.ValueString())
	if errors.Is(err, client.ErrNotFound) {
		return errAliasNotFound
	}

	if err != nil {
		return err
	}

	return m.fromAPI(ctx, raw)
}

func (r *firewallAliasResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan firewallAliasModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body, diags := plan.toAPI(ctx)
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	uuid, err := r.client.AddItem(ctx, aliasAdd, aliasKey, body)
	if err != nil {
		resp.Diagnostics.AddError("Unable to create the firewall alias "+plan.Name.String(), err.Error())

		return
	}

	plan.ID = types.StringValue(uuid)
	// Save the ID first: the alias exists even if the next calls fail.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), uuid)...)

	if err := r.read(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Unable to read the firewall alias "+uuid+" after creating it", err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)

	if err := r.client.Reconfigure(ctx, aliasReconfigure); err != nil {
		resp.Diagnostics.AddError("Firewall alias created but not applied", err.Error())
	}
}

func (r *firewallAliasResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state firewallAliasModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.read(ctx, &state)
	if errors.Is(err, errAliasNotFound) {
		resp.State.RemoveResource(ctx)

		return
	}

	if err != nil {
		resp.Diagnostics.AddError("Unable to read the firewall alias "+state.ID.ValueString(), err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *firewallAliasResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state firewallAliasModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)

	if resp.Diagnostics.HasError() {
		return
	}

	plan.ID = state.ID

	body, diags := plan.toAPI(ctx)
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.SetItem(ctx, aliasSet, aliasKey, plan.ID.ValueString(), body); err != nil {
		resp.Diagnostics.AddError("Unable to update the firewall alias "+plan.ID.ValueString(), err.Error())

		return
	}

	if err := r.read(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Unable to read the firewall alias "+plan.ID.ValueString()+" after updating it", err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)

	if err := r.client.Reconfigure(ctx, aliasReconfigure); err != nil {
		resp.Diagnostics.AddError("Firewall alias updated but not applied", err.Error())
	}
}

func (r *firewallAliasResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state firewallAliasModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.DelItem(ctx, aliasDel, state.ID.ValueString())
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError(
			"Unable to delete the firewall alias "+state.Name.String(),
			err.Error()+"\n\nAn alias still used by a rule or another alias cannot be deleted.",
		)

		return
	}

	if err := r.client.Reconfigure(ctx, aliasReconfigure); err != nil {
		resp.Diagnostics.AddError("Firewall alias deleted but the change was not applied", err.Error())
	}
}

// ImportState accepts the alias UUID or its name.
func (r *firewallAliasResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID

	if !uuidPattern.MatchString(id) {
		var found struct {
			UUID string `json:"uuid"`
		}

		// The answer is {"uuid": "..."}, or [] when no alias has this name.
		var raw json.RawMessage
		if err := r.client.Get(ctx, aliasGetUUID+"/"+url.PathEscape(id), &raw); err != nil {
			resp.Diagnostics.AddError("Unable to look up the firewall alias "+id, err.Error())

			return
		}

		_ = json.Unmarshal(raw, &found) // An empty list leaves found.UUID empty.
		if found.UUID == "" {
			resp.Diagnostics.AddError(
				"Firewall alias not found",
				fmt.Sprintf("No alias is named %q. Import by UUID or by exact alias name.", id),
			)

			return
		}

		id = found.UUID
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}
