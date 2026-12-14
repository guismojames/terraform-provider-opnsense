// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/guismojames/terraform-provider-opnsense/internal/client"
)

// uuidPattern matches the UUIDs OPNsense gives to model items.
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// clientFromProviderData returns the API client handed over by the provider
// Configure method. It returns nil without error while the provider is not
// configured yet (Terraform calls Configure on resources early).
func clientFromProviderData(data any) (*client.Client, diag.Diagnostics) {
	var diags diag.Diagnostics

	if data == nil {
		return nil, diags
	}

	c, ok := data.(*client.Client)
	if !ok {
		diags.AddError(
			"Unexpected provider data",
			fmt.Sprintf("Expected *client.Client, got %T. Please report this issue to the provider developers.", data),
		)
	}

	return c, diags
}

// apiBool converts a Terraform boolean to the "1"/"0" strings of the API.
func apiBool(v types.Bool) string {
	if v.ValueBool() {
		return "1"
	}

	return "0"
}

// boolFromAPI converts an API boolean ("1", "0" or "") to a Terraform value.
func boolFromAPI(s string) types.Bool {
	return types.BoolValue(s == "1")
}

// sortedStrings returns the elements of a set of strings, sorted.
func sortedStrings(ctx context.Context, set types.Set) ([]string, diag.Diagnostics) {
	values := []string{}
	if set.IsNull() || set.IsUnknown() {
		return values, nil
	}

	diags := set.ElementsAs(ctx, &values, false)
	sort.Strings(values)

	return values, diags
}

// stringSet builds a set of strings, empty (not null) when values is empty.
func stringSet(ctx context.Context, values []string) (types.Set, diag.Diagnostics) {
	if values == nil {
		values = []string{}
	}

	return types.SetValueFrom(ctx, types.StringType, values)
}

// selectedFromAPI returns the selected, non-empty keys of an option list.
func selectedFromAPI(raw json.RawMessage) ([]string, error) {
	keys, err := client.SelectedKeys(raw)
	if err != nil {
		return nil, err
	}

	out := keys[:0]

	for _, k := range keys {
		if k != "" {
			out = append(out, k)
		}
	}

	return out, nil
}
