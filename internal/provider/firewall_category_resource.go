// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/guismojames/terraform-provider-opnsense/internal/client"
)

// API paths of the firewall category controller. Categories have no
// service to reconfigure.
const (
	categorySearch = "firewall/category/searchItem"
	categoryGet    = "firewall/category/getItem"
	categoryAdd    = "firewall/category/addItem"
	categorySet    = "firewall/category/setItem"
	categoryDel    = "firewall/category/delItem"
	categoryKey    = "category"
)

var (
	_ resource.Resource                = &firewallCategoryResource{}
	_ resource.ResourceWithConfigure   = &firewallCategoryResource{}
	_ resource.ResourceWithImportState = &firewallCategoryResource{}
)

// NewFirewallCategoryResource returns the opnsense_firewall_category resource.
func NewFirewallCategoryResource() resource.Resource {
	return &firewallCategoryResource{}
}

type firewallCategoryResource struct {
	client *client.Client
}

type firewallCategoryModel struct {
	ID    types.String `tfsdk:"id"`
	Name  types.String `tfsdk:"name"`
	Color types.String `tfsdk:"color"`
}

type categoryItem struct {
	Name  *string `json:"name"`
	Color string  `json:"color"`
}

type categoryRow struct {
	UUID  string `json:"uuid"`
	Name  string `json:"name"`
	Color string `json:"color"`
}

var errCategoryNotFound = errors.New("category not found")

// findCategoryByName returns the category with this exact name.
func findCategoryByName(ctx context.Context, c *client.Client, name string) (categoryRow, error) {
	rows, err := c.SearchItems(ctx, categorySearch)
	if err != nil {
		return categoryRow{}, err
	}

	for _, raw := range rows {
		var row categoryRow
		if err := json.Unmarshal(raw, &row); err != nil {
			return categoryRow{}, fmt.Errorf("decoding category: %w", err)
		}

		if row.Name == name && row.UUID != "" {
			return row, nil
		}
	}

	return categoryRow{}, fmt.Errorf("%w: no category is named %q", errCategoryNotFound, name)
}

func (r *firewallCategoryResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_firewall_category"
}

func (r *firewallCategoryResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a firewall category (**Firewall > Categories**): a label grouping rules " +
			"and aliases in the web interface. Rules and aliases reference categories by UUID, the `id` of this " +
			"resource.\n\n" +
			"Renaming a category also renames it in the legacy rules using it. A category still used by a legacy " +
			"rule cannot be deleted.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "UUID of the category.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Name of the category, unique, without comma.",
				Required:            true,
			},
			"color": schema.StringAttribute{
				MarkdownDescription: "Color of the category in the web interface, as 6 hexadecimal digits " +
					"without `#` (for example `1f77b4`). Defaults to an empty string (no color).",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
		},
	}
}

func (r *firewallCategoryResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c, diags := clientFromProviderData(req.ProviderData)
	resp.Diagnostics.Append(diags...)
	r.client = c
}

func (m *firewallCategoryModel) body() map[string]string {
	return map[string]string{"name": m.Name.ValueString(), "color": m.Color.ValueString()}
}

// read fetches the category m.ID into m.
func (r *firewallCategoryResource) read(ctx context.Context, m *firewallCategoryModel) error {
	raw, err := r.client.GetItem(ctx, categoryGet, m.ID.ValueString())
	if errors.Is(err, client.ErrNotFound) {
		return errCategoryNotFound
	}

	if err != nil {
		return err
	}

	var item categoryItem
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding category: %w", err)
	}

	if item.Name == nil {
		return errCategoryNotFound
	}

	m.Name = types.StringValue(*item.Name)
	m.Color = types.StringValue(item.Color)

	return nil
}

func (r *firewallCategoryResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan firewallCategoryModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	uuid, err := r.client.AddItem(ctx, categoryAdd, categoryKey, plan.body())
	if err != nil {
		resp.Diagnostics.AddError("Unable to create the firewall category "+plan.Name.String(), err.Error())

		return
	}

	plan.ID = types.StringValue(uuid)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), uuid)...)

	if err := r.read(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Unable to read the firewall category "+uuid+" after creating it", err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *firewallCategoryResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state firewallCategoryModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.read(ctx, &state)
	if errors.Is(err, errCategoryNotFound) {
		resp.State.RemoveResource(ctx)

		return
	}

	if err != nil {
		resp.Diagnostics.AddError("Unable to read the firewall category "+state.ID.ValueString(), err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *firewallCategoryResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state firewallCategoryModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)

	if resp.Diagnostics.HasError() {
		return
	}

	plan.ID = state.ID

	if err := r.client.SetItem(ctx, categorySet, categoryKey, plan.ID.ValueString(), plan.body()); err != nil {
		resp.Diagnostics.AddError("Unable to update the firewall category "+plan.ID.ValueString(), err.Error())

		return
	}

	if err := r.read(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Unable to read the firewall category "+plan.ID.ValueString()+" after updating it", err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *firewallCategoryResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state firewallCategoryModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.DelItem(ctx, categoryDel, state.ID.ValueString())
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Unable to delete the firewall category "+state.Name.String(), err.Error())
	}
}

// categoryNamePattern matches a valid category name (no comma).
var categoryNamePattern = regexp.MustCompile(`^[^,]+$`)

// ImportState accepts the category UUID or its name.
func (r *firewallCategoryResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID

	if !uuidPattern.MatchString(id) {
		if !categoryNamePattern.MatchString(id) {
			resp.Diagnostics.AddError("Invalid firewall category ID", "Expected a category UUID or name, got "+fmt.Sprintf("%q", id))

			return
		}

		row, err := findCategoryByName(ctx, r.client, id)
		if err != nil {
			resp.Diagnostics.AddError("Unable to import the firewall category "+id, err.Error())

			return
		}

		id = row.UUID
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}
