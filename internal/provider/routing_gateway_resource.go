// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// gatewayEndpoints are the commands of routing/settings (System > Gateways >
// Configuration): searchGateway, getGateway, addGateway, setGateway,
// delGateway and reconfigure, items wrapped as {"gateway_item": {...}}.
var gatewayEndpoints = ruleEndpoints{
	controller: "routing/settings",
	label:      "gateway",
	object:     "Gateway",
	key:        "gateway_item",
	applyPath:  "routing/settings/reconfigure",
}

// gatewayUUIDPattern matches the version 4 UUIDs that getGateway and
// setGateway accept (Type::isUUID); other identifiers are taken as names.
var gatewayUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

var (
	_ resource.Resource                = &gatewayResource{}
	_ resource.ResourceWithConfigure   = &gatewayResource{}
	_ resource.ResourceWithImportState = &gatewayResource{}
)

// NewGatewayResource returns the opnsense_routing_gateway resource.
func NewGatewayResource() resource.Resource {
	return &gatewayResource{core: ruleCore[gatewayModel, *gatewayModel]{ep: gatewayEndpoints}}
}

type gatewayResource struct {
	core ruleCore[gatewayModel, *gatewayModel]
}

type gatewayModel struct {
	ID                types.String `tfsdk:"id"`
	Name              types.String `tfsdk:"name"`
	Description       types.String `tfsdk:"description"`
	Interface         types.String `tfsdk:"interface"`
	IPProtocol        types.String `tfsdk:"ip_protocol"`
	Gateway           types.String `tfsdk:"gateway"`
	Enabled           types.Bool   `tfsdk:"enabled"`
	DefaultGateway    types.Bool   `tfsdk:"default_gateway"`
	FarGateway        types.Bool   `tfsdk:"far_gateway"`
	MonitorDisable    types.Bool   `tfsdk:"monitor_disable"`
	MonitorNoRoute    types.Bool   `tfsdk:"monitor_noroute"`
	MonitorKillStates types.Bool   `tfsdk:"monitor_killstates"`
	Monitor           types.String `tfsdk:"monitor"`
	ForceDown         types.Bool   `tfsdk:"force_down"`
	Priority          types.Int64  `tfsdk:"priority"`
	Weight            types.Int64  `tfsdk:"weight"`
	LatencyLow        types.Int64  `tfsdk:"latency_low"`
	LatencyHigh       types.Int64  `tfsdk:"latency_high"`
	LossLow           types.Int64  `tfsdk:"loss_low"`
	LossHigh          types.Int64  `tfsdk:"loss_high"`
	Interval          types.Int64  `tfsdk:"interval"`
	TimePeriod        types.Int64  `tfsdk:"time_period"`
	LossInterval      types.Int64  `tfsdk:"loss_interval"`
	DataLength        types.Int64  `tfsdk:"data_length"`
}

// gatewayWrite is the body sent to addGateway and setGateway.
type gatewayWrite struct {
	Name              string `json:"name"`
	Description       string `json:"descr"`
	Interface         string `json:"interface"`
	IPProtocol        string `json:"ipprotocol"`
	Gateway           string `json:"gateway"`
	Disabled          string `json:"disabled"`
	DefaultGW         string `json:"defaultgw"`
	FarGW             string `json:"fargw"`
	MonitorDisable    string `json:"monitor_disable"`
	MonitorNoRoute    string `json:"monitor_noroute"`
	MonitorKillStates string `json:"monitor_killstates"`
	Monitor           string `json:"monitor"`
	ForceDown         string `json:"force_down"`
	Priority          string `json:"priority"`
	Weight            string `json:"weight"`
	LatencyLow        string `json:"latencylow"`
	LatencyHigh       string `json:"latencyhigh"`
	LossLow           string `json:"losslow"`
	LossHigh          string `json:"losshigh"`
	Interval          string `json:"interval"`
	TimePeriod        string `json:"time_period"`
	LossInterval      string `json:"loss_interval"`
	DataLength        string `json:"data_length"`
}

// gatewayRead is the getGateway answer: interface and ipprotocol are option lists.
type gatewayRead struct {
	gatewayWrite

	Interface  json.RawMessage `json:"interface"`
	IPProtocol json.RawMessage `json:"ipprotocol"`
}

func (m *gatewayModel) getID() types.String   { return m.ID }
func (m *gatewayModel) setID(id types.String) { m.ID = id }

func (r *gatewayResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_routing_gateway"
}

func optionalBool(description string, def bool) schema.BoolAttribute {
	return schema.BoolAttribute{
		MarkdownDescription: description,
		Optional:            true,
		Computed:            true,
		Default:             booldefault.StaticBool(def),
	}
}

func dpingerInt(description string) schema.Int64Attribute {
	return schema.Int64Attribute{
		MarkdownDescription: description + " When null, the dpinger default applies.",
		Optional:            true,
	}
}

func (r *gatewayResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a gateway (**System > Gateways > Configuration**, API `routing/settings`; " +
			"tested on OPNsense 26.7). Changes are applied after each create, update and delete " +
			"(`routing/settings/reconfigure`), which reloads the routes of the firewall.\n\n" +
			"~> **The default route follows the gateways.** For each IP protocol, OPNsense routes the default " +
			"traffic through the first enabled gateway, ordered by `default_gateway` and then by `priority` " +
			"(lowest first). Setting `default_gateway`, or a `priority` lower than the current default " +
			"gateway's, can move the default route and cut the access to the firewall.\n\n" +
			"The dynamic gateways of DHCP or PPPoE interfaces (such as `WAN_DHCP`) and the gateways stored " +
			"with an identifier that is not a version 4 UUID (older configurations) cannot be updated " +
			"through the API: they cannot be managed or imported.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("gateway"),
			"name": schema.StringAttribute{
				MarkdownDescription: "Name of the gateway (letters, digits, `_` and `-`, at most 32 characters), " +
					"used by the routes and the rules. OPNsense does not allow renaming a gateway: changing " +
					"it replaces the gateway.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Description of the gateway. Defaults to an empty string.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"interface": schema.StringAttribute{
				MarkdownDescription: "Interface of the gateway, by its identifier: `wan`, `lan`, `opt1`...",
				Required:            true,
			},
			"ip_protocol": schema.StringAttribute{
				MarkdownDescription: "IP protocol: `inet` (IPv4, default) or `inet6` (IPv6).",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("inet"),
			},
			"gateway": schema.StringAttribute{
				MarkdownDescription: "Address of the gateway. An empty string (default) or `dynamic` takes it " +
					"from the interface, which must then have a dynamic address.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"enabled": optionalBool("Whether the gateway is enabled. Defaults to `true`.", true),
			"default_gateway": optionalBool("Upstream gateway: candidate for the default route before "+
				"the others. Defaults to `false`.", false),
			"far_gateway": optionalBool("Far gateway: the address is outside the subnet of the interface. "+
				"Defaults to `false`.", false),
			"monitor_disable": optionalBool("Disable the monitoring of the gateway: it is then always "+
				"considered up. Defaults to `true`, as in OPNsense.", true),
			"monitor_noroute": optionalBool("Do not add a host route to the monitor address. Defaults "+
				"to `false`.", false),
			"monitor_killstates": optionalBool("Kill the states of the gateway when it goes down. "+
				"Defaults to `false`.", false),
			"monitor": schema.StringAttribute{
				MarkdownDescription: "Address to monitor; an empty string (default) monitors the gateway itself.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"force_down": optionalBool("Mark the gateway down. Defaults to `false`.", false),
			"priority": schema.Int64Attribute{
				MarkdownDescription: "Priority, from 0 to 255; the lowest wins the default route. Defaults to " +
					"`255`.",
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(255),
			},
			"weight": schema.Int64Attribute{
				MarkdownDescription: "Weight in a gateway group, from 1 to 10. Defaults to `1`.",
				Optional:            true,
				Computed:            true,
				Default:             int64default.StaticInt64(1),
			},
			"latency_low":   dpingerInt("Low latency threshold, in milliseconds (default 200)."),
			"latency_high":  dpingerInt("High latency threshold, in milliseconds (default 500)."),
			"loss_low":      dpingerInt("Low packet loss threshold, in percent (default 10)."),
			"loss_high":     dpingerInt("High packet loss threshold, in percent (default 20)."),
			"interval":      dpingerInt("Probe interval, in seconds (default 1)."),
			"time_period":   dpingerInt("Time period over which the results are averaged, in seconds (default 60)."),
			"loss_interval": dpingerInt("Time after which a probe is considered lost, in seconds (default 4)."),
			"data_length":   dpingerInt("Data payload of the probes, in bytes (default 1)."),
		},
	}
}

func (r *gatewayResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

// toAPI implements ruleModel; building this body cannot fail.
func (m *gatewayModel) toAPI(context.Context) (any, diag.Diagnostics) { //nolint:unparam // Interface method.
	return gatewayWrite{
		Name:              m.Name.ValueString(),
		Description:       m.Description.ValueString(),
		Interface:         m.Interface.ValueString(),
		IPProtocol:        m.IPProtocol.ValueString(),
		Gateway:           m.Gateway.ValueString(),
		Disabled:          apiBool(types.BoolValue(!m.Enabled.ValueBool())),
		DefaultGW:         apiBool(m.DefaultGateway),
		FarGW:             apiBool(m.FarGateway),
		MonitorDisable:    apiBool(m.MonitorDisable),
		MonitorNoRoute:    apiBool(m.MonitorNoRoute),
		MonitorKillStates: apiBool(m.MonitorKillStates),
		Monitor:           m.Monitor.ValueString(),
		ForceDown:         apiBool(m.ForceDown),
		Priority:          intToAPI(m.Priority),
		Weight:            intToAPI(m.Weight),
		LatencyLow:        intToAPI(m.LatencyLow),
		LatencyHigh:       intToAPI(m.LatencyHigh),
		LossLow:           intToAPI(m.LossLow),
		LossHigh:          intToAPI(m.LossHigh),
		Interval:          intToAPI(m.Interval),
		TimePeriod:        intToAPI(m.TimePeriod),
		LossInterval:      intToAPI(m.LossInterval),
		DataLength:        intToAPI(m.DataLength),
	}, nil
}

func (m *gatewayModel) fromAPI(_ context.Context, raw json.RawMessage) error {
	var item gatewayRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding gateway: %w", err)
	}

	// getGateway answers the form of a new gateway when it does not take
	// the identifier as a UUID.
	if item.Name == "" {
		return errors.New("OPNsense returned a gateway without name: the identifier is not a version 4 UUID " +
			"that getGateway accepts")
	}

	iface, err := optionString("interface", item.Interface)
	if err != nil {
		return err
	}

	proto, err := optionString("ipprotocol", item.IPProtocol)
	if err != nil {
		return err
	}

	ints := map[string]*types.Int64{
		"priority": &m.Priority, "weight": &m.Weight, "latencylow": &m.LatencyLow, "latencyhigh": &m.LatencyHigh,
		"losslow": &m.LossLow, "losshigh": &m.LossHigh, "interval": &m.Interval, "time_period": &m.TimePeriod,
		"loss_interval": &m.LossInterval, "data_length": &m.DataLength,
	}
	values := map[string]string{
		"priority": item.Priority, "weight": item.Weight, "latencylow": item.LatencyLow,
		"latencyhigh": item.LatencyHigh, "losslow": item.LossLow, "losshigh": item.LossHigh,
		"interval": item.Interval, "time_period": item.TimePeriod, "loss_interval": item.LossInterval,
		"data_length": item.DataLength,
	}

	for field, target := range ints {
		v, err := intFromAPI(field, values[field])
		if err != nil {
			return err
		}

		*target = v
	}

	m.Name = types.StringValue(item.Name)
	m.Description = types.StringValue(item.Description)
	m.Interface = iface
	m.IPProtocol = proto
	m.Gateway = types.StringValue(item.Gateway)
	m.Enabled = types.BoolValue(!boolFromAPI(item.Disabled).ValueBool())
	m.DefaultGateway = boolFromAPI(item.DefaultGW)
	m.FarGateway = boolFromAPI(item.FarGW)
	m.MonitorDisable = boolFromAPI(item.MonitorDisable)
	m.MonitorNoRoute = boolFromAPI(item.MonitorNoRoute)
	m.MonitorKillStates = boolFromAPI(item.MonitorKillStates)
	m.Monitor = types.StringValue(item.Monitor)
	m.ForceDown = boolFromAPI(item.ForceDown)

	return nil
}

func (r *gatewayResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *gatewayResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *gatewayResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *gatewayResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the UUID or the name of the gateway.
func (r *gatewayResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID

	if !gatewayUUIDPattern.MatchString(id) {
		rows, err := r.core.client.SearchItems(ctx, gatewayEndpoints.cmd("search"))
		if err != nil {
			resp.Diagnostics.AddError("Unable to search the gateways", err.Error())

			return
		}

		id = ""

		for _, raw := range rows {
			var row struct {
				UUID string `json:"uuid"`
				Name string `json:"name"`
			}

			if json.Unmarshal(raw, &row) == nil && row.Name == req.ID {
				id = row.UUID
			}
		}

		switch {
		case id == "":
			resp.Diagnostics.AddError("Unknown gateway",
				fmt.Sprintf("No gateway has the UUID or the name %q.", req.ID))

			return
		case !gatewayUUIDPattern.MatchString(id):
			resp.Diagnostics.AddError("Gateway not manageable through the API",
				fmt.Sprintf("The gateway %q is a dynamic gateway or is stored with the identifier %q, which "+
					"is not a version 4 UUID: OPNsense cannot update it through the API.", req.ID, id))

			return
		}
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}
