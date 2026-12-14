// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/guismojames/terraform-provider-opnsense/internal/client"
)

var (
	_ datasource.DataSource              = &firewallCategoryDataSource{}
	_ datasource.DataSourceWithConfigure = &firewallCategoryDataSource{}
)

// NewFirewallCategoryDataSource returns the opnsense_firewall_category data source.
func NewFirewallCategoryDataSource() datasource.DataSource {
	return &firewallCategoryDataSource{}
}

type firewallCategoryDataSource struct {
	client *client.Client
}

func (d *firewallCategoryDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_firewall_category"
}

func (d *firewallCategoryDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Looks up an existing firewall category by name, for example to set the " +
			"`categories` of rules and aliases (which take category UUIDs) without managing the category.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "Exact name of the category.",
				Required:            true,
			},
			"id": schema.StringAttribute{
				MarkdownDescription: "UUID of the category.",
				Computed:            true,
			},
			"color": schema.StringAttribute{
				MarkdownDescription: "Color of the category (6 hexadecimal digits), or an empty string.",
				Computed:            true,
			},
		},
	}
}

func (d *firewallCategoryDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c, diags := clientFromProviderData(req.ProviderData)
	resp.Diagnostics.Append(diags...)
	d.client = c
}

func (d *firewallCategoryDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m firewallCategoryModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}

	row, err := findCategoryByName(ctx, d.client, m.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Unable to find the firewall category "+m.Name.String(), err.Error())

		return
	}

	m.ID = types.StringValue(row.UUID)
	m.Color = types.StringValue(row.Color)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
