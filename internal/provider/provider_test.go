// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

// testAccProtoV6ProviderFactories instantiates the provider during
// acceptance testing (resource.TestCase.ProtoV6ProviderFactories).
var testAccProtoV6ProviderFactories = map[string]func() (tfprotov6.ProviderServer, error){
	"opnsense": providerserver.NewProtocol6WithError(New("test")()),
}

func TestProviderServer(t *testing.T) {
	t.Parallel()

	if _, err := testAccProtoV6ProviderFactories["opnsense"](); err != nil {
		t.Fatalf("unexpected error creating provider server: %s", err)
	}
}

func TestProviderSchema(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	resp := &provider.SchemaResponse{}

	New("test")().Schema(ctx, provider.SchemaRequest{}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("schema diagnostics: %+v", resp.Diagnostics)
	}

	if diags := resp.Schema.ValidateImplementation(ctx); diags.HasError() {
		t.Fatalf("schema validation diagnostics: %+v", diags)
	}
}
