// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// ipsecRemoteEndpoints are the remote authentication commands of ipsec/connections.
var ipsecRemoteEndpoints = ipsecEndpoints("Remote", "remote", "IPsec remote authentication")

var (
	_ resource.Resource                = &ipsecConnectionRemoteResource{}
	_ resource.ResourceWithConfigure   = &ipsecConnectionRemoteResource{}
	_ resource.ResourceWithImportState = &ipsecConnectionRemoteResource{}
)

// NewIPsecConnectionRemoteResource returns the opnsense_ipsec_connection_remote resource.
func NewIPsecConnectionRemoteResource() resource.Resource {
	return &ipsecConnectionRemoteResource{
		core: ruleCore[ipsecRemoteModel, *ipsecRemoteModel]{ep: ipsecRemoteEndpoints},
	}
}

type ipsecConnectionRemoteResource struct {
	core ruleCore[ipsecRemoteModel, *ipsecRemoteModel]
}

type ipsecRemoteModel struct {
	ipsecAuthModel

	Groups         types.Set `tfsdk:"groups"`
	CACertificates types.Set `tfsdk:"ca_certificates"`
}

type ipsecRemoteWrite struct {
	ipsecAuthWrite

	Groups  string `json:"groups"`
	CACerts string `json:"cacerts"`
}

type ipsecRemoteRead struct {
	ipsecAuthRead

	Groups  json.RawMessage `json:"groups"`
	CACerts json.RawMessage `json:"cacerts"`
}

func (m *ipsecRemoteModel) toAPI(ctx context.Context) (any, diag.Diagnostics) {
	var diags diag.Diagnostics

	body := ipsecRemoteWrite{
		ipsecAuthWrite: m.write(ctx, &diags),
		Groups:         joinSet(ctx, m.Groups, &diags),
		CACerts:        joinSet(ctx, m.CACertificates, &diags),
	}

	return body, diags
}

func (m *ipsecRemoteModel) fromAPI(ctx context.Context, raw json.RawMessage) error {
	var item ipsecRemoteRead
	if err := decodeAuth(raw, "remote", &item); err != nil {
		return err
	}

	var err error

	if m.Groups, err = optionSet(ctx, "groups", item.Groups); err != nil {
		return err
	}

	if m.CACertificates, err = optionSet(ctx, "cacerts", item.CACerts); err != nil {
		return err
	}

	return m.read(ctx, item.ipsecAuthRead)
}

func (r *ipsecConnectionRemoteResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ipsec_connection_remote"
}

func (r *ipsecConnectionRemoteResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attributes := ipsecAuthAttributes("remote")
	attributes["groups"] = emptySetAttribute("Names of the local groups a remote user must belong to " +
		"(EAP and Xauth authentication).")
	attributes["ca_certificates"] = emptySetAttribute("Reference IDs of the certificate authorities the " +
		"remote certificate must be issued by.")

	resp.Schema = schema.Schema{
		MarkdownDescription: ipsecAuthSchemaDescription("remote", "Remote"),
		Attributes:          attributes,
	}
}

func (r *ipsecConnectionRemoteResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.core.configure(req, resp)
}

func (r *ipsecConnectionRemoteResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.core.create(ctx, req, resp)
}

func (r *ipsecConnectionRemoteResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.core.readResource(ctx, req, resp)
}

func (r *ipsecConnectionRemoteResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.core.update(ctx, req, resp)
}

func (r *ipsecConnectionRemoteResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.core.delete(ctx, req, resp)
}

// ImportState accepts the remote authentication UUID.
func (r *ipsecConnectionRemoteResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.core.importState(ctx, req, resp)
}
