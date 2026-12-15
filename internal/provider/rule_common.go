// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/guismojames/terraform-provider-opnsense/internal/client"
)

// Shared lifecycle of the resources stored as UUID-keyed items of a model
// controller: the firewall rules (FilterBaseController: getRule, addRule,
// setRule, delRule and apply, items wrapped as {"rule": {...}}) and the
// IPsec objects (getConnection, addConnection... applied by
// ipsec/service/reconfigure).

// ruleEndpoints names the API commands of one kind of item.
type ruleEndpoints struct {
	controller string // For example "firewall/filter".
	label      string // For example "firewall filter rule", used in messages.
	object     string // Command suffix: "Rule" (default), "Connection", "Item"...
	key        string // Envelope key of the item: "rule" (default).
	applyPath  string // Apply command: controller + "/apply" (default).
	// enabledPath, when set, returns {"enabled": ...} for a service that can
	// be disabled: a failed apply is then accepted while it is disabled.
	enabledPath string
}

// cmd returns the path of a command, for example cmd("get") = "firewall/filter/getRule".
func (e ruleEndpoints) cmd(verb string) string {
	object := e.object
	if object == "" {
		object = "Rule"
	}

	return e.controller + "/" + verb + object
}

func (e ruleEndpoints) itemKey() string {
	if e.key == "" {
		return "rule"
	}

	return e.key
}

func (e ruleEndpoints) apply() string {
	if e.applyPath == "" {
		return e.controller + "/apply"
	}

	return e.applyPath
}

// ruleModel is implemented by the pointer to each rule resource model.
type ruleModel interface {
	getID() types.String
	setID(id types.String)
	toAPI(ctx context.Context) (any, diag.Diagnostics)
	// fromAPI fills the model from a getRule answer. It may read the prior
	// values still in the model (see keepCase).
	fromAPI(ctx context.Context, raw json.RawMessage) error
}

// errRuleNotFound is returned when getRule does not return a rule.
var errRuleNotFound = errors.New("rule not found")

// ruleCore holds the client and endpoints of a rule resource and implements
// its CRUD and import methods for the model type M.
type ruleCore[M any, P interface {
	*M
	ruleModel
}] struct {
	client *client.Client
	ep     ruleEndpoints
}

func (r *ruleCore[M, P]) configure(req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c, diags := clientFromProviderData(req.ProviderData)
	resp.Diagnostics.Append(diags...)
	r.client = c
}

// read fetches the rule m.ID into m. It returns errRuleNotFound when the
// rule does not exist.
func (r *ruleCore[M, P]) read(ctx context.Context, m P) error {
	raw, err := r.client.GetItem(ctx, r.ep.cmd("get"), m.getID().ValueString())
	if errors.Is(err, client.ErrNotFound) {
		return errRuleNotFound
	}

	if err != nil {
		return err
	}

	return m.fromAPI(ctx, raw)
}

func (r *ruleCore[M, P]) apply(ctx context.Context, diags *diag.Diagnostics, what string) {
	var err error
	if r.ep.enabledPath != "" {
		err = r.client.ReconfigureService(ctx, r.ep.apply(), r.ep.enabledPath)
	} else {
		err = r.client.Reconfigure(ctx, r.ep.apply())
	}

	if err != nil {
		diags.AddError(fmt.Sprintf("The %s was %s but the change was not applied", r.ep.label, what), err.Error())
	}
}

func (r *ruleCore[M, P]) create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	plan := P(new(M))

	resp.Diagnostics.Append(req.Plan.Get(ctx, plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body, diags := plan.toAPI(ctx)
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	uuid, err := r.client.AddItem(ctx, r.ep.cmd("add"), r.ep.itemKey(), body)
	if err != nil {
		resp.Diagnostics.AddError("Unable to create the "+r.ep.label, err.Error())

		return
	}

	plan.setID(types.StringValue(uuid))
	// Save the ID first: the rule exists even if the next calls fail.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), uuid)...)

	if err := r.read(ctx, plan); err != nil {
		resp.Diagnostics.AddError("Unable to read the "+r.ep.label+" "+uuid+" after creating it", err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	r.apply(ctx, &resp.Diagnostics, "created")
}

func (r *ruleCore[M, P]) readResource(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	state := P(new(M))

	resp.Diagnostics.Append(req.State.Get(ctx, state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.read(ctx, state)
	if errors.Is(err, errRuleNotFound) {
		resp.State.RemoveResource(ctx)

		return
	}

	if err != nil {
		resp.Diagnostics.AddError("Unable to read the "+r.ep.label+" "+state.getID().ValueString(), err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *ruleCore[M, P]) update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	plan, state := P(new(M)), P(new(M))

	resp.Diagnostics.Append(req.Plan.Get(ctx, plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, state)...)

	if resp.Diagnostics.HasError() {
		return
	}

	plan.setID(state.getID())
	id := plan.getID().ValueString()

	body, diags := plan.toAPI(ctx)
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.SetItem(ctx, r.ep.cmd("set"), r.ep.itemKey(), id, body); err != nil {
		resp.Diagnostics.AddError("Unable to update the "+r.ep.label+" "+id, err.Error())

		return
	}

	if err := r.read(ctx, plan); err != nil {
		resp.Diagnostics.AddError("Unable to read the "+r.ep.label+" "+id+" after updating it", err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	r.apply(ctx, &resp.Diagnostics, "updated")
}

func (r *ruleCore[M, P]) delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	state := P(new(M))

	resp.Diagnostics.Append(req.State.Get(ctx, state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.getID().ValueString()

	err := r.client.DelItem(ctx, r.ep.cmd("del"), id)
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Unable to delete the "+r.ep.label+" "+id, err.Error())

		return
	}

	r.apply(ctx, &resp.Diagnostics, "deleted")
}

// importState accepts the item UUID.
func (r *ruleCore[M, P]) importState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if !uuidPattern.MatchString(req.ID) {
		resp.Diagnostics.AddError(
			"Invalid "+r.ep.label+" ID",
			fmt.Sprintf("Expected the UUID of the %s, got %q. Find it with the %s API "+
				"or in the edit dialog of the web interface.", r.ep.label, req.ID, r.ep.cmd("search")),
		)

		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
}

// Schema attributes shared by the rule resources.

func ruleIDAttribute() schema.StringAttribute { return idAttribute("rule") }

// idAttribute is the computed UUID of an item, "UUID of the <what>.".
func idAttribute(what string) schema.StringAttribute {
	return schema.StringAttribute{
		MarkdownDescription: "UUID of the " + what + ".",
		Computed:            true,
		PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
	}
}

func ruleSequenceAttribute() schema.Int64Attribute {
	return schema.Int64Attribute{
		MarkdownDescription: "Evaluation order of the rule, from 1 to 999999, lower first. " +
			"Defaults to the next free sequence number, chosen by the firewall.",
		Optional:      true,
		Computed:      true,
		PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
	}
}
