// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

// Package provider implements the OPNsense Terraform/OpenTofu provider.
package provider

import (
	"context"
	"os"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/guismojames/terraform-provider-opnsense/internal/client"
)

// Environment variables used as fallback for the provider configuration.
// They are shared with the companion Ansible collection.
const (
	EnvURI       = "OPNSENSE_URI"
	EnvAPIKey    = "OPNSENSE_API_KEY"
	EnvAPISecret = "OPNSENSE_API_SECRET"
	EnvInsecure  = "OPNSENSE_INSECURE"
)

// Ensure OPNsenseProvider satisfies the provider interface.
var _ provider.Provider = &OPNsenseProvider{}

// OPNsenseProvider defines the provider implementation.
type OPNsenseProvider struct {
	// version is set to the provider version on release, "dev" when the
	// provider is built and run locally, and "test" when running tests.
	version string
}

// OPNsenseProviderModel describes the provider configuration data model.
type OPNsenseProviderModel struct {
	URI       types.String `tfsdk:"uri"`
	APIKey    types.String `tfsdk:"api_key"`
	APISecret types.String `tfsdk:"api_secret"`
	Insecure  types.Bool   `tfsdk:"insecure"`
}

// New returns a constructor for the provider, as expected by providerserver.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &OPNsenseProvider{
			version: version,
		}
	}
}

// Metadata returns the provider type name and version.
func (p *OPNsenseProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "opnsense"
	resp.Version = p.version
}

// Schema defines the provider-level configuration.
func (p *OPNsenseProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage [OPNsense](https://opnsense.org/) firewalls through the OPNsense REST API.",
		Attributes: map[string]schema.Attribute{
			"uri": schema.StringAttribute{
				MarkdownDescription: "Base URL of the OPNsense instance, for example `https://opnsense.example.com`. " +
					"May also be set with the `" + EnvURI + "` environment variable.",
				Optional: true,
			},
			"api_key": schema.StringAttribute{
				MarkdownDescription: "OPNsense API key. May also be set with the `" + EnvAPIKey + "` environment variable.",
				Optional:            true,
				Sensitive:           true,
			},
			"api_secret": schema.StringAttribute{
				MarkdownDescription: "OPNsense API secret. May also be set with the `" + EnvAPISecret + "` environment variable.",
				Optional:            true,
				Sensitive:           true,
			},
			"insecure": schema.BoolAttribute{
				MarkdownDescription: "Skip TLS certificate verification. Defaults to `false`. " +
					"May also be set with the `" + EnvInsecure + "` environment variable.",
				Optional: true,
			},
		},
	}
}

// Configure resolves the provider configuration (attributes first, then
// environment variables), builds the API client and shares it with resources
// and data sources: their Configure method receives a *client.Client.
func (p *OPNsenseProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg OPNsenseProviderModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	stringAttrs := []struct {
		name  string
		value types.String
		env   string
	}{
		{"uri", cfg.URI, EnvURI},
		{"api_key", cfg.APIKey, EnvAPIKey},
		{"api_secret", cfg.APISecret, EnvAPISecret},
	}

	resolved := make(map[string]string, len(stringAttrs))

	for _, a := range stringAttrs {
		if a.value.IsUnknown() {
			resp.Diagnostics.AddAttributeError(
				path.Root(a.name),
				"Unknown OPNsense provider configuration value",
				"The provider cannot be configured with an unknown value for \""+a.name+"\". "+
					"Set a static value or use the "+a.env+" environment variable.",
			)

			continue
		}

		value := os.Getenv(a.env)
		if !a.value.IsNull() {
			value = a.value.ValueString()
		}

		if value == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root(a.name),
				"Missing OPNsense provider configuration value",
				"Set the \""+a.name+"\" attribute or the "+a.env+" environment variable.",
			)

			continue
		}

		resolved[a.name] = value
	}

	insecure := false

	switch {
	case cfg.Insecure.IsUnknown():
		resp.Diagnostics.AddAttributeError(
			path.Root("insecure"),
			"Unknown OPNsense provider configuration value",
			"The provider cannot be configured with an unknown value for \"insecure\".",
		)
	case !cfg.Insecure.IsNull():
		insecure = cfg.Insecure.ValueBool()
	default:
		if raw, ok := os.LookupEnv(EnvInsecure); ok && raw != "" {
			parsed, err := strconv.ParseBool(raw)
			if err != nil {
				resp.Diagnostics.AddAttributeError(
					path.Root("insecure"),
					"Invalid OPNsense provider configuration value",
					"The "+EnvInsecure+" environment variable must be a boolean: "+err.Error(),
				)
			}

			insecure = parsed
		}
	}

	if resp.Diagnostics.HasError() {
		return
	}

	apiClient, err := client.New(client.Config{
		URI:       resolved["uri"],
		APIKey:    resolved["api_key"],
		APISecret: resolved["api_secret"],
		Insecure:  insecure,
		UserAgent: "terraform-provider-opnsense/" + p.version,
	})
	if err != nil {
		resp.Diagnostics.AddAttributeError(
			path.Root("uri"),
			"Invalid OPNsense provider configuration",
			err.Error(),
		)

		return
	}

	resp.DataSourceData = apiClient
	resp.ResourceData = apiClient
}

// Resources lists the resources implemented by the provider.
func (p *OPNsenseProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewFirewallAliasResource,
		NewFirewallCategoryResource,
		NewFirewallFilterRuleResource,
		NewFirewallSourceNATRuleResource,
		NewFirewallDestinationNATRuleResource,
		NewFirewallOneToOneNATRuleResource,
		NewIPsecConnectionResource,
		NewIPsecConnectionLocalResource,
		NewIPsecConnectionRemoteResource,
		NewIPsecConnectionChildResource,
		NewIPsecPreSharedKeyResource,
		NewStaticRouteResource,
		NewGatewayResource,
		NewNetsnmpGeneralResource,
		NewNetsnmpUserResource,
	}
}

// DataSources lists the data sources implemented by the provider.
func (p *OPNsenseProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewFirewallCategoryDataSource,
	}
}
