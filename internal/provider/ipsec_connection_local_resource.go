// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
)

// ipsecLocalEndpoints are the local authentication commands of ipsec/connections.
var ipsecLocalEndpoints = ipsecEndpoints("Local", "local", "IPsec local authentication")

var (
	_ resource.Resource                = &ipsecConnectionLocalResource{}
	_ resource.ResourceWithConfigure   = &ipsecConnectionLocalResource{}
	_ resource.ResourceWithImportState = &ipsecConnectionLocalResource{}
)

// NewIPsecConnectionLocalResource returns the opnsense_ipsec_connection_local resource.
func NewIPsecConnectionLocalResource() resource.Resource {
	return &ipsecConnectionLocalResource{
		core: ruleCore[ipsecLocalModel, *ipsecLocalModel]{ep: ipsecLocalEndpoints},
	}
}

type ipsecConnectionLocalResource struct {
	core ruleCore[ipsecLocalModel, *ipsecLocalModel]
}

type ipsecLocalModel struct {
	ipsecAuthModel
}

func (m *ipsecLocalModel) toAPI(ctx context.Context) (any, diag.Diagnostics) {
	var diags diag.Diagnostics

	return m.write(ctx, &diags), diags
}

func (m *ipsecLocalModel) fromAPI(ctx context.Context, raw json.RawMessage) error {
	var item ipsecAuthRead
	if err := decodeAuth(raw, "local", &item); err != nil {
		return err
	}

	return m.read(ctx, item)
}

func (r *ipsecConnectionLocalResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ipsec_connection_local"
}

func (r *ipsecConnectionLocalResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: ipsecAuthSchemaDescription("local", "Local"),
		Attributes:          ipsecAuthAttributes("local"),
	}
}

func (r *ipsecConnectionLocalResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

func (r *ipsecConnectionLocalResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *ipsecConnectionLocalResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *ipsecConnectionLocalResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *ipsecConnectionLocalResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the local authentication UUID.
func (r *ipsecConnectionLocalResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
