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

// staticRouteEndpoints are the commands of routes/routes (System > Routes >
// Configuration): searchroute, getroute, addroute, setroute, delroute and
// reconfigure, items wrapped as {"route": {...}}.
var staticRouteEndpoints = ruleEndpoints{
	controller: "routes/routes",
	label:      "static route",
	object:     "route",
	key:        "route",
	applyPath:  "routes/routes/reconfigure",
}

var (
	_ resource.Resource                = &staticRouteResource{}
	_ resource.ResourceWithConfigure   = &staticRouteResource{}
	_ resource.ResourceWithImportState = &staticRouteResource{}
)

// NewStaticRouteResource returns the opnsense_routes_static_route resource.
func NewStaticRouteResource() resource.Resource {
	return &staticRouteResource{
		core: ruleCore[staticRouteModel, *staticRouteModel]{ep: staticRouteEndpoints},
	}
}

type staticRouteResource struct {
	core ruleCore[staticRouteModel, *staticRouteModel]
}

type staticRouteModel struct {
	ID          types.String `tfsdk:"id"`
	Network     types.String `tfsdk:"network"`
	Gateway     types.String `tfsdk:"gateway"`
	Description types.String `tfsdk:"description"`
	Enabled     types.Bool   `tfsdk:"enabled"`
}

// staticRouteWrite is the body sent to addroute and setroute.
type staticRouteWrite struct {
	Network     string `json:"network"`
	Gateway     string `json:"gateway"`
	Description string `json:"descr"`
	Enabled     string `json:"enabled"`
}

// staticRouteRead is the getroute answer; gateway is an option list of the
// gateways ({"WAN_GW": {"value": "WAN_GW - 192.0.2.1", "selected": 1}, ...}).
type staticRouteRead struct {
	Network     string          `json:"network"`
	Gateway     json.RawMessage `json:"gateway"`
	Description string          `json:"descr"`
	Enabled     string          `json:"enabled"`
}

func (m *staticRouteModel) getID() types.String   { return m.ID }
func (m *staticRouteModel) setID(id types.String) { m.ID = id }

func (r *staticRouteResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_routes_static_route"
}

func (r *staticRouteResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a static route (**System > Routes > Configuration**, API `routes/routes`; " +
			"tested on OPNsense 26.7). Changes are applied after each create, update and delete " +
			"(`routes/routes/reconfigure`), which reloads the routing table of the firewall.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("static route"),
			"network": schema.StringAttribute{
				MarkdownDescription: "Destination network in CIDR notation, for example `10.20.0.0/16` or " +
					"`2001:db8::/32`. Its IP protocol must match the gateway's, except that an IPv4 network " +
					"may use an IPv6 gateway (RFC 5549).",
				Required: true,
			},
			"gateway": schema.StringAttribute{
				MarkdownDescription: "Name of the gateway (**System > Gateways > Configuration**), for example " +
					"`WAN_GW`. `Null4` and `Null6` discard the traffic (blackhole route).",
				Required: true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Description of the route. Defaults to an empty string.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the route is installed. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
		},
	}
}

func (r *staticRouteResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

// toAPI implements ruleModel; building this body cannot fail.
func (m *staticRouteModel) toAPI(context.Context) (any, diag.Diagnostics) { //nolint:unparam // Interface method.
	return staticRouteWrite{
		Network:     m.Network.ValueString(),
		Gateway:     m.Gateway.ValueString(),
		Description: m.Description.ValueString(),
		Enabled:     apiBool(m.Enabled),
	}, nil
}

func (m *staticRouteModel) fromAPI(_ context.Context, raw json.RawMessage) error {
	var item staticRouteRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding static route: %w", err)
	}

	gateway, err := optionString("gateway", item.Gateway)
	if err != nil {
		return err
	}

	m.Network = types.StringValue(item.Network)
	m.Gateway = gateway
	m.Description = types.StringValue(item.Description)
	m.Enabled = boolFromAPI(item.Enabled)

	return nil
}

func (r *staticRouteResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *staticRouteResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *staticRouteResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *staticRouteResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the static route UUID.
func (r *staticRouteResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
