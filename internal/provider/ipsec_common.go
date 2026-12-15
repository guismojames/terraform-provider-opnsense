// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// IPsec objects (VPN > IPsec > Connections, OPNsense 26.7): connections and
// their local authentications, remote authentications and children live in
// the ipsec/connections controller; pre-shared keys in ipsec/pre_shared_keys.
// Changes are applied by ipsec/service/reconfigure, which reloads strongSwan
// without dropping the established tunnels. While IPsec is disabled, it
// generates the configuration but reports "failed" (stopping the stopped
// service fails): ipsecEnabledPath tells this case apart.

const (
	ipsecConnectionsController = "ipsec/connections"
	ipsecApplyPath             = "ipsec/service/reconfigure"
	ipsecEnabledPath           = "ipsec/connections/isEnabled"
)

// ipsecEndpoints returns the endpoints of an object of the ipsec/connections controller.
func ipsecEndpoints(object, key, label string) ruleEndpoints {
	return ruleEndpoints{
		controller:  ipsecConnectionsController,
		label:       label,
		object:      object,
		key:         key,
		applyPath:   ipsecApplyPath,
		enabledPath: ipsecEnabledPath,
	}
}

// intToAPI returns the API value of an optional integer: empty when null.
func intToAPI(v types.Int64) string {
	if v.IsNull() || v.IsUnknown() {
		return ""
	}

	return strconv.FormatInt(v.ValueInt64(), 10)
}

// intFromAPI parses an optional integer field: null when empty.
func intFromAPI(field, s string) (types.Int64, error) {
	if s == "" {
		return types.Int64Null(), nil
	}

	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return types.Int64{}, fmt.Errorf("%s %q: %w", field, s, err)
	}

	return types.Int64Value(n), nil
}

// optionListValue returns the selected, non-empty keys of an option list, in API
// order, as a list of strings.
func optionListValue(ctx context.Context, field string, raw json.RawMessage) (types.List, error) {
	keys, err := selectedFromAPI(raw)
	if err != nil {
		return types.List{}, fmt.Errorf("%s: %w", field, err)
	}

	list, diags := types.ListValueFrom(ctx, types.StringType, keys)
	if diags.HasError() {
		return types.List{}, fmt.Errorf("%s: %v", field, diags)
	}

	return list, nil
}

// joinList returns the elements of a list of strings joined by commas.
func joinList(ctx context.Context, list types.List, diags *diag.Diagnostics) string {
	values := []string{}
	if !list.IsNull() && !list.IsUnknown() {
		diags.Append(list.ElementsAs(ctx, &values, false)...)
	}

	return strings.Join(values, ",")
}

// emptyStringList returns an empty (not null) list of strings.
func emptyStringList() types.List {
	return types.ListValueMust(types.StringType, []attr.Value{})
}

// stringSetOf returns a set of the given strings, for schema defaults.
func stringSetOf(values ...string) types.Set {
	elems := make([]attr.Value, 0, len(values))
	for _, v := range values {
		elems = append(elems, types.StringValue(v))
	}

	return types.SetValueMust(types.StringType, elems)
}
