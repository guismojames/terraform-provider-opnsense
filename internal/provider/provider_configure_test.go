// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/guismojames/terraform-provider-opnsense/internal/client"
)

// configure runs the provider Configure method with the given attribute
// values (nil means null).
func configure(t *testing.T, attrs map[string]any) *provider.ConfigureResponse {
	t.Helper()

	ctx := t.Context()
	p := New("test")()

	schemaResp := &provider.SchemaResponse{}
	p.Schema(ctx, provider.SchemaRequest{}, schemaResp)

	values := map[string]tftypes.Value{}

	for _, name := range []string{"uri", "api_key", "api_secret"} {
		values[name] = tftypes.NewValue(tftypes.String, attrs[name])
	}

	values["insecure"] = tftypes.NewValue(tftypes.Bool, attrs["insecure"])

	req := provider.ConfigureRequest{
		Config: tfsdk.Config{
			Schema: schemaResp.Schema,
			Raw:    tftypes.NewValue(schemaResp.Schema.Type().TerraformType(ctx), values),
		},
	}
	resp := &provider.ConfigureResponse{}
	p.Configure(ctx, req, resp)

	return resp
}

func clearEnv(t *testing.T) {
	t.Helper()

	for _, name := range []string{EnvURI, EnvAPIKey, EnvAPISecret, EnvInsecure} {
		t.Setenv(name, "")
	}
}

func TestConfigureAttributes(t *testing.T) {
	clearEnv(t)

	resp := configure(t, map[string]any{
		"uri": "https://fw.example.com", "api_key": "k", "api_secret": "s", "insecure": true,
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
	}

	if _, ok := resp.ResourceData.(*client.Client); !ok {
		t.Errorf("ResourceData is %T, want *client.Client", resp.ResourceData)
	}

	if _, ok := resp.DataSourceData.(*client.Client); !ok {
		t.Errorf("DataSourceData is %T, want *client.Client", resp.DataSourceData)
	}
}

func TestConfigureEnvironment(t *testing.T) {
	clearEnv(t)
	t.Setenv(EnvURI, "https://fw.example.com")
	t.Setenv(EnvAPIKey, "k")
	t.Setenv(EnvAPISecret, "s")
	t.Setenv(EnvInsecure, "true")

	if resp := configure(t, nil); resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
	}

	t.Setenv(EnvInsecure, "maybe")

	if resp := configure(t, nil); !resp.Diagnostics.HasError() {
		t.Error("expected an error for an invalid " + EnvInsecure)
	}
}

func TestConfigureErrors(t *testing.T) {
	clearEnv(t)

	if resp := configure(t, nil); resp.Diagnostics.ErrorsCount() != 3 {
		t.Errorf("expected 3 missing-value errors, got %v", resp.Diagnostics)
	}

	resp := configure(t, map[string]any{"uri": "fw.example.com", "api_key": "k", "api_secret": "s"})
	if !resp.Diagnostics.HasError() || resp.ResourceData != nil {
		t.Errorf("expected an invalid URI error, got %v", resp.Diagnostics)
	}
}
