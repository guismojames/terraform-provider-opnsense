// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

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

// optionString returns the selected, non-empty keys of an option list,
// joined by commas (a single key for single-choice fields).
func optionString(field string, raw json.RawMessage) (types.String, error) {
	keys, err := selectedFromAPI(raw)
	if err != nil {
		return types.String{}, fmt.Errorf("%s: %w", field, err)
	}

	return types.StringValue(strings.Join(keys, ",")), nil
}

// optionSet returns the selected, non-empty keys of an option list as a set.
func optionSet(ctx context.Context, field string, raw json.RawMessage) (types.Set, error) {
	keys, err := selectedFromAPI(raw)
	if err != nil {
		return types.Set{}, fmt.Errorf("%s: %w", field, err)
	}

	set, diags := stringSet(ctx, keys)
	if diags.HasError() {
		return types.Set{}, fmt.Errorf("%s: %v", field, diags)
	}

	return set, nil
}

// joinSet returns the sorted elements of a set of strings joined by commas.
func joinSet(ctx context.Context, set types.Set, diags *diag.Diagnostics) string {
	values, d := sortedStrings(ctx, set)
	diags.Append(d...)

	return strings.Join(values, ",")
}

// sequenceToAPI returns the API value of an optional sequence: empty when
// unknown, so that the firewall picks the next free number.
func sequenceToAPI(v types.Int64) string {
	if v.IsNull() || v.IsUnknown() {
		return ""
	}

	return strconv.FormatInt(v.ValueInt64(), 10)
}

// sequenceFromAPI parses the sequence of a rule.
func sequenceFromAPI(s string) (types.Int64, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return types.Int64{}, fmt.Errorf("sequence %q: %w", s, err)
	}

	return types.Int64Value(n), nil
}

// anyToAPI maps "any" to the empty value some option fields use for it.
func anyToAPI(v types.String) string {
	if v.ValueString() == "any" {
		return ""
	}

	return v.ValueString()
}

// anyFromAPI maps an empty option value back to "any".
func anyFromAPI(v types.String) types.String {
	if v.ValueString() == "" {
		return types.StringValue("any")
	}

	return v
}

// keepCase returns prior when it differs from current by case only, so that
// values the API lower-cases (protocol names) do not show as a change.
func keepCase(prior, current types.String) types.String {
	if !prior.IsNull() && !prior.IsUnknown() && prior.ValueString() != current.ValueString() &&
		strings.EqualFold(prior.ValueString(), current.ValueString()) {
		return prior
	}

	return current
}
