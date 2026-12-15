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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// ipsecPreSharedKeyEndpoints are the commands of ipsec/pre_shared_keys.
var ipsecPreSharedKeyEndpoints = ruleEndpoints{
	controller:  "ipsec/pre_shared_keys",
	label:       "IPsec pre-shared key",
	object:      "Item",
	key:         "preSharedKey",
	applyPath:   ipsecApplyPath,
	enabledPath: ipsecEnabledPath,
}

var (
	_ resource.Resource                = &ipsecPreSharedKeyResource{}
	_ resource.ResourceWithConfigure   = &ipsecPreSharedKeyResource{}
	_ resource.ResourceWithImportState = &ipsecPreSharedKeyResource{}
)

// NewIPsecPreSharedKeyResource returns the opnsense_ipsec_pre_shared_key resource.
func NewIPsecPreSharedKeyResource() resource.Resource {
	return &ipsecPreSharedKeyResource{
		core: ruleCore[ipsecPreSharedKeyModel, *ipsecPreSharedKeyModel]{ep: ipsecPreSharedKeyEndpoints},
	}
}

type ipsecPreSharedKeyResource struct {
	core ruleCore[ipsecPreSharedKeyModel, *ipsecPreSharedKeyModel]
}

type ipsecPreSharedKeyModel struct {
	ID             types.String `tfsdk:"id"`
	Identity       types.String `tfsdk:"identity"`
	RemoteIdentity types.String `tfsdk:"remote_identity"`
	Type           types.String `tfsdk:"type"`
	Key            types.String `tfsdk:"key"`
	Description    types.String `tfsdk:"description"`
}

// ipsecPreSharedKeyWrite is the body sent to addItem and setItem.
type ipsecPreSharedKeyWrite struct {
	Ident       string `json:"ident"`
	RemoteIdent string `json:"remote_ident"`
	KeyType     string `json:"keyType"`
	Key         string `json:"Key"`
	Description string `json:"description"`
}

// ipsecPreSharedKeyRead is the getItem answer.
type ipsecPreSharedKeyRead struct {
	Ident       string          `json:"ident"`
	RemoteIdent string          `json:"remote_ident"`
	KeyType     json.RawMessage `json:"keyType"`
	Key         string          `json:"Key"`
	Description string          `json:"description"`
}

func (m *ipsecPreSharedKeyModel) getID() types.String   { return m.ID }
func (m *ipsecPreSharedKeyModel) setID(id types.String) { m.ID = id }

func (r *ipsecPreSharedKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ipsec_pre_shared_key"
}

func (r *ipsecPreSharedKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages an IPsec pre-shared key (**VPN > IPsec > Pre-Shared Keys**, API " +
			"`ipsec/pre_shared_keys`; tested on OPNsense 26.7). strongSwan picks the key whose identities " +
			"match the local and remote identities of a connection using `psk` authentication.\n\n" +
			"The key is stored in the Terraform state: protect the state accordingly. Changes are applied " +
			"after each create, update and delete (`ipsec/service/reconfigure`).",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("pre-shared key"),
			"identity": schema.StringAttribute{
				MarkdownDescription: "Local identity (address, FQDN, `user@domain`...). Unique together with " +
					"`remote_identity`.",
				Required: true,
			},
			"remote_identity": schema.StringAttribute{
				MarkdownDescription: "Remote identity; an empty string matches any peer. Defaults to an " +
					"empty string.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "Key type: `PSK` (IKE pre-shared key) or `EAP` (EAP secret). Defaults to " +
					"`PSK`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("PSK"),
			},
			"key": schema.StringAttribute{
				MarkdownDescription: "The pre-shared key.",
				Required:            true,
				Sensitive:           true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Description of the key. Defaults to an empty string.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
		},
	}
}

func (r *ipsecPreSharedKeyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

// toAPI implements ruleModel; building this body cannot fail.
func (m *ipsecPreSharedKeyModel) toAPI(context.Context) (any, diag.Diagnostics) { //nolint:unparam // Interface method.
	return ipsecPreSharedKeyWrite{
		Ident:       m.Identity.ValueString(),
		RemoteIdent: m.RemoteIdentity.ValueString(),
		KeyType:     m.Type.ValueString(),
		Key:         m.Key.ValueString(),
		Description: m.Description.ValueString(),
	}, nil
}

func (m *ipsecPreSharedKeyModel) fromAPI(_ context.Context, raw json.RawMessage) error {
	var item ipsecPreSharedKeyRead
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("decoding IPsec pre-shared key: %w", err)
	}

	keyType, err := optionString("keyType", item.KeyType)
	if err != nil {
		return err
	}

	m.Identity = types.StringValue(item.Ident)
	m.RemoteIdentity = types.StringValue(item.RemoteIdent)
	m.Type = keyType
	m.Key = types.StringValue(item.Key)
	m.Description = types.StringValue(item.Description)

	return nil
}

func (r *ipsecPreSharedKeyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *ipsecPreSharedKeyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *ipsecPreSharedKeyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *ipsecPreSharedKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the pre-shared key UUID.
func (r *ipsecPreSharedKeyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
