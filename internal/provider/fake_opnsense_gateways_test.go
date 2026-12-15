// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

// Fake of routing/settings (System > Gateways > Configuration), following
// Gateways.xml, Gateways.php and SettingsController.php of opnsense/core 26.7.

var fakeGatewayName = regexp.MustCompile(`^[a-zA-Z0-9_\-]{1,32}$`)

func newFakeGateways() *fakeRuleStore {
	store := &fakeRuleStore{rules: map[string]map[string]string{}}
	store.spec = fakeRuleSpec{
		object: "Gateway", key: "gateway_item", noSequence: true,
		defaults: map[string]string{
			"disabled": "0", "name": "", "descr": "", "interface": "wan", "ipprotocol": "inet", "gateway": "",
			"defaultgw": "0", "fargw": "0", "monitor_disable": "1", "monitor_noroute": "0",
			"monitor_killstates": "0", "monitor": "", "force_down": "0", "priority": "255", "weight": "1",
			"latencylow": "", "latencyhigh": "", "losslow": "", "losshigh": "", "interval": "",
			"time_period": "", "loss_interval": "", "data_length": "",
		},
		options: map[string][]string{"interface": {"wan", "lan", "opt1"}, "ipprotocol": {"inet", "inet6"}},
		validate: func(id string, gw map[string]string) map[string]string {
			out := map[string]string{}

			if !fakeGatewayName.MatchString(gw["name"]) {
				out["gateway_item.name"] = "A valid gateway name must be specified."
			}

			if old, ok := store.rules[id]; ok && old["name"] != gw["name"] {
				out["gateway_item.name"] = "Changing name on a gateway is not allowed."
			}

			for other, o := range store.rules {
				if other == id {
					continue
				}

				if o["name"] == gw["name"] {
					out["gateway_item.name"] = "Gateway with this name already exists."
				}

				if gw["gateway"] != "" && o["gateway"] == gw["gateway"] {
					out["gateway_item.gateway"] = "This gateway IP address already exists."
				}
			}

			for _, key := range []string{"gateway", "monitor"} {
				if gw[key] == "" || gw[key] == "dynamic" {
					continue
				}

				addr, err := netip.ParseAddr(gw[key])
				if gw["ipprotocol"] == "inet" && (err != nil || !addr.Is4()) {
					out["gateway_item."+key] = "Invalid IPv4 address"
				} else if gw["ipprotocol"] == "inet6" && (err != nil || !addr.Is6()) {
					out["gateway_item."+key] = "Invalid IPv6 address"
				}
			}

			if !intBetween(gw["priority"], 0, 255) {
				out["gateway_item.priority"] = "Priority must be a value between 1 and 255."
			}

			if !intBetween(gw["weight"], 1, 10) {
				out["gateway_item.weight"] = "Value should be between 1 and 10."
			}

			return out
		},
	}

	return store
}

// serveGateways answers the /api/routing/settings/ requests; rest is the path after it.
func (f *fakeOPNsense) serveGateways(w http.ResponseWriter, r *http.Request, rest string) any {
	action, arg, _ := strings.Cut(rest, "/")

	switch {
	case action == "reconfigure" && r.Method == http.MethodPost:
		f.gatewayReconfigures++

		return map[string]any{"status": "ok"}
	case action == "searchGateway":
		rows := []map[string]any{
			// A dynamic gateway: its search UUID is its name.
			{"uuid": "WAN_DHCP", "name": "WAN_DHCP", "interface": "wan"},
		}
		for id, gw := range f.gateways.rules {
			rows = append(rows, map[string]any{"uuid": id, "name": gw["name"], "interface": gw["interface"]})
		}

		return map[string]any{"rows": rows, "total": len(rows)}
	case action == "delGateway" && r.Method == http.MethodPost:
		if gw, ok := f.gateways.rules[arg]; ok {
			for _, route := range f.routes.rules {
				if route["gateway"] == gw["name"] {
					w.WriteHeader(http.StatusBadRequest)

					return map[string]any{"errorMessage": "Gateway " + gw["name"] +
						" cannot be deleted because it is in use on Static Route(s) '" + route["network"] + "'"}
				}
			}
		}
	}

	return f.gateways.serve(w, r, rest)
}
